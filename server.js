const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const { execFile } = require("child_process");
const { promisify } = require("util");
const { Readable } = require("stream");
const { pipeline } = require("stream/promises");
const execFileAsync = promisify(execFile);
const express = require("express");
const session = require("express-session");
const pgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const multer = require("multer");
const { sessionOptions, requireLogin, createLoginHandler } = require("./auth");
const { createClient } = require("@supabase/supabase-js");
const { createBulkApproveHandler } = require("./bulk-approve");

const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY);

// Signed URLs used to be requested one at a time, in parallel, inside a
// Promise.all -- that's one Storage API round trip per row. Fine at a
// handful of rows, a real slowdown once a list grows into the hundreds
// (raw_media and posts both crossed that line by Nov 2026). Supabase's
// createSignedUrls (plural) signs a whole batch in one request; this
// wraps it so every list endpoint below can ask once instead of N times.
async function signPathsBatch(bucket, paths) {
    const uniquePaths = [...new Set(paths.filter(Boolean))];
    if (!uniquePaths.length) return {};
    const { data, error } = await supabase.storage.from(bucket).createSignedUrls(uniquePaths, 3600);
    if (error || !data) return {};
    const map = {};
    data.forEach(d => { if (d.path) map[d.path] = d.signedUrl; });
    return map;
}

// Default cap for list endpoints that previously fetched a whole table's
// history on every page load. Lists are already ordered newest-first, so
// this just stops the response (and the signed-URL batch behind it) from
// growing without bound as more posts/clips pile up day after day.
const LIST_LIMIT = 150;

// Sessions used to live in plain server memory (express-session's default
// store) -- fine on a laptop, broken here: Render's free plan spins the
// service down after 15 min idle, and every manual deploy (constant, since
// there's still no GitHub webhook) restarts the process too. Either one
// wiped every logged-in session with no warning. Backing sessions with the
// same Supabase Postgres database already in use fixes that -- logins now
// survive restarts and deploys. Same pooler connection run-migration.js uses.
const sessionPool = new Pool({
    host: "aws-0-us-east-1.pooler.supabase.com",
    port: 6543,
    user: "postgres.bfutcalcoegtdtbnpysy",
    password: process.env.DB_PASS,
    database: "postgres",
    ssl: { rejectUnauthorized: false },
});

// ffmpeg-full specifically, not the system "ffmpeg" -- the plain Homebrew
// ffmpeg formula doesn't ship libfreetype, so it has no drawtext filter.
// Full path so this doesn't depend on PATH or on Josh's own shell setup.
// Real bug found 2026-10-19: this was hardcoded to the Homebrew path that
// only exists on Josh's own Mac, so every trim/crop/finish call has been
// silently crashing (spawn ENOENT) on the actual deployed Render site this
// whole time -- every test that ever "worked" was against localhost, never
// against production. Render's own Node environment ships ffmpeg/ffprobe on
// PATH already (confirmed, not assumed -- see the deploy log check after
// this fix), so resolve by platform instead of hardcoding one machine's path.
const FFMPEG_BIN = process.platform === "darwin" ? "/opt/homebrew/opt/ffmpeg-full/bin/ffmpeg" : "ffmpeg";
const FFPROBE_BIN = process.platform === "darwin" ? "/opt/homebrew/opt/ffmpeg-full/bin/ffprobe" : "ffprobe";

const app = express();
// Render (and most host platforms) terminate TLS at their own proxy and
// forward to this app over plain HTTP -- without this, Express thinks every
// request is insecure and silently refuses to set the secure session
// cookie, so nobody could ever actually stay logged in once deployed.
app.set("trust proxy", 1);
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));
app.use(session(sessionOptions(new pgSession({ pool: sessionPool, createTableIfMissing: true }))));

function requireOwner(req, res, next) {
    if (!req.session.user || req.session.user.role !== "owner") return res.status(403).json({ error: "owner only" });
    next();
}

// A user sees every client if they're an owner, otherwise only the ones
// listed in user_client_access -- enforced here, not left to the client.
async function clientsVisibleTo(user) {
    if (user.role === "owner") {
        const { data } = await supabase.from("clients").select("*");
        return data || [];
    }
    const { data } = await supabase
        .from("user_client_access")
        .select("clients(*)")
        .eq("user_id", user.id);
    return (data || []).map(row => row.clients);
}

// Same idea as clientsVisibleTo, but for the Calendar permission toggle Josh
// asked for 2026-11-07 -- a staff member can see a company without being
// allowed to schedule/send for it. Owners always have it (nothing to toggle
// for them, same pattern as general access).
async function clientsWithCalendarAccess(user) {
    if (user.role === "owner") {
        const { data } = await supabase.from("clients").select("*");
        return data || [];
    }
    const { data } = await supabase
        .from("user_client_access")
        .select("clients(*)")
        .eq("user_id", user.id).eq("can_calendar", true);
    return (data || []).map(row => row.clients);
}

app.get("/health", (req, res) => res.json({ ok: true }));

// Session is saved before replying -- see createLoginHandler in auth.js.
app.post("/api/login", createLoginHandler(async email => {
    const { data: user } = await supabase.from("users").select("*").eq("email", email).single();
    return user;
}));

app.post("/api/logout", (req, res) => {
    req.session.destroy(() => res.json({ ok: true }));
});

app.post("/api/change-password", requireLogin, async (req, res) => {
    const { currentPassword, newPassword } = req.body;
    if (!newPassword || newPassword.length < 8) {
        return res.status(400).json({ error: "new password must be at least 8 characters" });
    }

    const { data: user } = await supabase.from("users").select("*").eq("id", req.session.user.id).single();
    if (!user || !(await bcrypt.compare(currentPassword || "", user.password_hash))) {
        return res.status(401).json({ error: "current password is wrong" });
    }

    const hash = await bcrypt.hash(newPassword, 10);
    const { error } = await supabase.from("users").update({ password_hash: hash }).eq("id", user.id);
    if (error) return res.status(500).json({ error: error.message });
    res.json({ ok: true });
});

app.get("/api/me", requireLogin, (req, res) => res.json(req.session.user));

app.get("/api/clients", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    // can_calendar added 2026-11-07 for the per-company Calendar toggle --
    // additive only, so every other tab's company picker (Learning, B-Roll,
    // Concepts...) keeps using this same list unaffected. Owners always true.
    const calClients = req.session.user.role === "owner" ? null : await clientsWithCalendarAccess(req.session.user);
    const calIds = calClients ? new Set(calClients.map(c => c.id)) : null;
    res.json(clients.map(c => ({ ...c, can_calendar: calIds ? calIds.has(c.id) : true })));
});

// Owner-only team management -- lets Josh add people himself instead of
// coming to Jarvis every time. Generates a real random temp password,
// returned once in the response (never stored in plaintext, never logged)
// for Josh to relay. No auto-email yet -- that needs an SMTP credential
// that doesn't exist here yet, flagged honestly rather than faked.
app.get("/api/users", requireOwner, async (req, res) => {
    const { data: users, error } = await supabase.from("users").select("id, email, name, role, created_at");
    if (error) return res.status(500).json({ error: error.message });

    const { data: access } = await supabase.from("user_client_access").select("user_id, can_calendar, clients(slug, name)");
    const withAccess = users.map(u => ({
        ...u,
        clients: u.role === "owner" ? "all" : (access || []).filter(a => a.user_id === u.id).map(a => ({ ...a.clients, can_calendar: a.can_calendar })),
    }));
    res.json(withAccess);
});

app.post("/api/users", requireOwner, async (req, res) => {
    const { email, name, clientSlugs } = req.body;
    if (!email || !name || !Array.isArray(clientSlugs) || !clientSlugs.length) {
        return res.status(400).json({ error: "email, name, and at least one client are required" });
    }

    const tempPassword = crypto.randomBytes(9).toString("base64").replace(/[+/=]/g, "").slice(0, 12);
    const hash = await bcrypt.hash(tempPassword, 10);

    const { data: user, error: userErr } = await supabase.from("users").insert({
        email, name, role: "staff", password_hash: hash,
    }).select().single();
    if (userErr) return res.status(500).json({ error: userErr.message });

    const { data: clients } = await supabase.from("clients").select("id, slug").in("slug", clientSlugs);
    const accessRows = clients.map(c => ({ user_id: user.id, client_id: c.id }));
    const { error: accessErr } = await supabase.from("user_client_access").insert(accessRows);
    if (accessErr) return res.status(500).json({ error: accessErr.message });

    res.json({ ok: true, user, tempPassword });
});

// Replaces a staff member's whole set of company access in one shot --
// Josh checks/unchecks boxes for that person and hits save, this just makes
// the database match exactly what's checked. Owners aren't editable here --
// their role already sees everything regardless of this table.
// calendarSlugs added 2026-11-07 for the per-company Calendar permission
// toggle -- must be a subset of clientSlugs; a company that isn't checked at
// all obviously can't have calendar access either.
app.put("/api/users/:id/access", requireOwner, async (req, res) => {
    const { clientSlugs, calendarSlugs } = req.body;
    if (!Array.isArray(clientSlugs)) return res.status(400).json({ error: "clientSlugs must be an array" });
    const calSet = new Set(Array.isArray(calendarSlugs) ? calendarSlugs : []);

    const { data: targetUser } = await supabase.from("users").select("id, role").eq("id", req.params.id).single();
    if (!targetUser) return res.status(404).json({ error: "not found" });
    if (targetUser.role === "owner") return res.status(400).json({ error: "owners already see everything" });

    const { error: delErr } = await supabase.from("user_client_access").delete().eq("user_id", targetUser.id);
    if (delErr) return res.status(500).json({ error: delErr.message });

    if (clientSlugs.length) {
        const { data: clients } = await supabase.from("clients").select("id, slug").in("slug", clientSlugs);
        const accessRows = clients.map(c => ({ user_id: targetUser.id, client_id: c.id, can_calendar: calSet.has(c.slug) }));
        const { error: insErr } = await supabase.from("user_client_access").insert(accessRows);
        if (insErr) return res.status(500).json({ error: insErr.message });
    }

    res.json({ ok: true });
});

// Owner-triggered reset for someone who lost/never got their temp password --
// doesn't need the old password, unlike the self-service change-password route.
app.post("/api/users/:id/reset-password", requireOwner, async (req, res) => {
    const { data: targetUser } = await supabase.from("users").select("id, email").eq("id", req.params.id).single();
    if (!targetUser) return res.status(404).json({ error: "not found" });

    const tempPassword = crypto.randomBytes(9).toString("base64").replace(/[+/=]/g, "").slice(0, 12);
    const hash = await bcrypt.hash(tempPassword, 10);
    const { error } = await supabase.from("users").update({ password_hash: hash }).eq("id", targetUser.id);
    if (error) return res.status(500).json({ error: error.message });

    res.json({ ok: true, tempPassword });
});

// Raw B-roll waiting for someone to turn it into a post, scoped to clients
// this user can actually see. Lightweight -- just how many per client, for
// the clickable client cards on the main page; the full list with playable
// video lives behind /api/clients/:slug/raw-media below.
app.get("/api/raw-media", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data, error } = await supabase
        .from("raw_media")
        .select("client_id, clients(name, slug)")
        .in("client_id", clientIds);
    if (error) return res.status(500).json({ error: error.message });
    const counts = {};
    for (const row of data) {
        const slug = row.clients.slug;
        if (!counts[slug]) counts[slug] = { slug, name: row.clients.name, count: 0 };
        counts[slug].count++;
    }
    res.json(Object.values(counts));
});

// Full B-roll list for one client, with a signed URL per item so the video
// is actually playable -- the bucket is private, so a bare storage_path
// isn't a usable link on its own.
app.get("/api/clients/:slug/raw-media", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const client = clients.find(c => c.slug === req.params.slug);
    if (!client) return res.status(403).json({ error: "no access to this client" });

    // ?offset=N pages past the newest LIST_LIMIT (added 2026-11-28: 811
    // Assist passed 150 clips, so everything older was unreachable -- no way
    // to see or download it). Same page size and ordering as before; no
    // offset = exactly the old first page.
    const offset = Math.max(0, parseInt(req.query.offset, 10) || 0);
    const { data, error, count } = await supabase
        .from("raw_media")
        .select("*", { count: "exact" })
        .eq("client_id", client.id)
        .order("received_at", { ascending: false })
        .range(offset, offset + LIST_LIMIT - 1);
    if (error) return res.status(500).json({ error: error.message });

    const urlMap = await signPathsBatch("raw-media", data.map(row => row.storage_path));
    const withUrls = data.map(row => ({ ...row, url: urlMap[row.storage_path] || null }));
    res.json({ client, media: withUrls, total: count == null ? withUrls.length : count, offset });
});

// Per-item B-roll download (Josh, 2026-11-28: every picture and video under
// every company needs a real Download that works on a phone, not just a
// desktop). The bucket is private and its signed URLs are cross-origin, so
// <a download> on them is ignored and iPhone Safari just opens a preview.
// This route is same-origin, login-protected, and re-checks company access
// on the row itself (same as delete/move) -- a user can only pull footage for
// a company they're scoped to. It streams the original file straight from
// Storage (never buffered in memory, so big videos are fine) with
// Content-Disposition: attachment, which is what makes phones and desktops
// actually save it. Read-only: never modifies the row or the file.
const BROLL_MIME_BY_EXT = {
    ".mp4": "video/mp4", ".m4v": "video/x-m4v", ".mov": "video/quicktime", ".webm": "video/webm", ".3gp": "video/3gpp",
    ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp",
    ".gif": "image/gif", ".heic": "image/heic", ".heif": "image/heif",
};

function brollDownloadFilename(row, clientSlug) {
    const fromPath = path.extname(row.storage_path || "").replace(/[^.a-zA-Z0-9]/g, "").toLowerCase();
    const ext = fromPath && fromPath.length <= 6 ? fromPath : (row.media_type === "video" ? ".mp4" : ".jpg");
    const day = row.received_at ? String(row.received_at).slice(0, 10) : "undated";
    const safeSlug = String(clientSlug || "broll").replace(/[^a-zA-Z0-9-]/g, "");
    return `${safeSlug}-broll-${day}-${String(row.id).slice(0, 8)}${ext}`;
}

app.get("/api/raw-media/:id/download", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);

    const { data: row, error: findErr } = await supabase
        .from("raw_media").select("id, client_id, media_type, storage_path, received_at")
        .eq("id", req.params.id).maybeSingle();
    if (findErr || !row) return res.status(404).json({ error: "not found" });
    const client = clients.find(c => c.id === row.client_id);
    if (!client) return res.status(403).json({ error: "no access to this client" });

    const { data: signed, error: signErr } = await supabase.storage
        .from("raw-media").createSignedUrl(row.storage_path, 300);
    if (signErr || !signed) return res.status(502).json({ error: "couldn't reach the file in storage" });

    let upstream;
    try {
        // identity: keep Storage from gzipping, so Content-Length passes
        // through and phones show real download progress.
        upstream = await fetch(signed.signedUrl, { headers: { "Accept-Encoding": "identity" } });
    } catch (err) {
        return res.status(502).json({ error: "couldn't reach the file in storage" });
    }
    if (!upstream.ok || !upstream.body) return res.status(502).json({ error: "couldn't fetch the file from storage" });

    const filename = brollDownloadFilename(row, client.slug);
    // Some older intake uploads were stored labeled text/plain; a phone told
    // "text/plain" may mangle the save, so only trust a real image/video type
    // and otherwise go by the file's extension.
    const upstreamType = (upstream.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    const contentType = /^(video|image)\//.test(upstreamType)
        ? upstreamType
        : (BROLL_MIME_BY_EXT[path.extname(filename).toLowerCase()] || (row.media_type === "video" ? "video/mp4" : "image/jpeg"));
    res.setHeader("Content-Type", contentType);
    const len = upstream.headers.get("content-length");
    if (len) res.setHeader("Content-Length", len);
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"; filename*=UTF-8''${encodeURIComponent(filename)}`);
    res.setHeader("Cache-Control", "private, no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");

    try {
        await pipeline(Readable.fromWeb(upstream.body), res);
    } catch (err) {
        // Usually just the user cancelling the download mid-transfer.
        if (!res.headersSent) {
            res.removeHeader("Content-Length");
            res.removeHeader("Content-Disposition");
            res.status(502).end();
        }
        else res.destroy();
    }
});

// Deletes a raw B-roll clip for real -- the Storage file and the row both,
// not just hiding it. Re-checks client access on the row itself (not just
// trusting the slug in the URL) so a user can't delete footage for a client
// they aren't actually scoped to.
app.delete("/api/raw-media/:id", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data: row, error: findErr } = await supabase
        .from("raw_media").select("*").eq("id", req.params.id).single();
    if (findErr || !row) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(row.client_id)) return res.status(403).json({ error: "no access to this client" });

    const { error: storageErr } = await supabase.storage.from("raw-media").remove([row.storage_path]);
    if (storageErr) return res.status(500).json({ error: "couldn't delete file: " + storageErr.message });

    const { error: dbErr } = await supabase.from("raw_media").delete().eq("id", row.id);
    if (dbErr) return res.status(500).json({ error: "couldn't delete record: " + dbErr.message });

    res.json({ ok: true });
});

// Moves a raw B-roll clip to a different company -- real need Josh flagged
// 2026-10-29: footage sometimes lands under the wrong client's intake group
// and needs reassigning (e.g. 811 Assist footage that actually belongs to
// AM Underground). Only moves the raw_media row's client_id -- the storage
// file itself doesn't move/rename, since client scoping is enforced by the
// client_id column and access checks everywhere this reads it, not by the
// physical storage path, so there's nothing load-bearing to migrate.
// Deliberately does NOT touch any post already created from this clip --
// a post that already exists keeps its own original client_id; this only
// affects the raw B-roll bin going forward.
app.post("/api/raw-media/:id/move-client", requireLogin, async (req, res) => {
    const { newClientId } = req.body;
    if (!newClientId) return res.status(400).json({ error: "newClientId required" });

    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data: row, error: findErr } = await supabase
        .from("raw_media").select("*").eq("id", req.params.id).single();
    if (findErr || !row) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(row.client_id)) return res.status(403).json({ error: "no access to this clip's current company" });
    if (!clientIds.includes(newClientId)) return res.status(403).json({ error: "no access to the destination company" });

    const { error: dbErr } = await supabase.from("raw_media").update({ client_id: newClientId }).eq("id", row.id);
    if (dbErr) return res.status(500).json({ error: dbErr.message });

    res.json({ ok: true });
});

// Shared helper for every Claude call this server makes. Calls the
// Anthropic API directly over HTTPS -- NOT the `claude` CLI. This server
// runs on Render, which has no CLI installed and no login profile, unlike
// the WhatsApp bot (which runs locally on Josh's Mac and can shell out to
// the CLI for exactly that reason). Three call sites in this file used to
// shell out to the CLI anyway and were real, latent production bugs --
// draftCaption (fixed 2026-10-28), deriveSearchKeywords and
// /api/concepts/generate (both fixed in the same pass once the first one
// surfaced the pattern). Haiku 5.5 runs adaptive thinking by default,
// which silently eats the whole max_tokens budget on a "thinking" block
// before writing any real output (hit this for real in testing --
// content[0] came back as an empty thinking block, stop_reason
// "max_tokens", no text at all) -- disabled here for every caller, since
// none of these tasks need reasoning. Returns null on any failure rather
// than throwing, so a drafting/generation hiccup never takes down the
// route that called it.
async function callClaude(prompt, maxTokens = 1024) {
    try {
        const resp = await fetch("https://api.anthropic.com/v1/messages", {
            method: "POST",
            headers: {
                "x-api-key": process.env.ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            body: JSON.stringify({
                model: "claude-haiku-5-5",
                max_tokens: maxTokens,
                thinking: { type: "disabled" },
                messages: [{ role: "user", content: prompt }],
            }),
        });
        const data = await resp.json();
        if (!resp.ok) {
            console.error("Claude call failed:", data);
            return null;
        }
        const textBlock = (data.content || []).find(b => b.type === "text");
        return (textBlock && textBlock.text || "").trim() || null;
    } catch (e) {
        console.error("Claude call failed:", e.message);
        return null;
    }
}

// Caption AND hook-text drafting automation. Originally this only drafted
// the caption -- real gap Josh caught 2026-10-28 using it live: he expected
// the on-screen hook (the short line burned onto the video at Finish time,
// stored in posts.overlay_text once that step runs) to be drafted too, not
// just the caption. Fixed by having one Claude call return both, stored as
// caption_draft and overlay_text_draft -- the Finish card's hook-text input
// pre-fills from overlay_text_draft now instead of starting blank.
//
// Pulls real, live context for the client -- recent human edits to past AI
// drafts (the learning-loop signal), standing text instructions from that
// client's Learning tab, plus the shared research and that client's
// marketing-plan text from caption_context -- and asks Claude directly.
// caption_context is DB-backed specifically so updating the research/
// marketing-plan text later never needs a code change or a Render
// redeploy, just an update to that table. Calls the Anthropic API directly
// (not the `claude` CLI -- this runs on Render, which has no CLI/login,
// unlike the WhatsApp bot which runs locally). Never throws past its
// caller -- a drafting failure should never block creating the post
// itself; it just leaves both drafts null, same as before this existed.
async function draftCaptionAndHook(clientId, rawMedia) {
    const [{ data: context }, { data: textInstructions }, { data: editHistory }] = await Promise.all([
        supabase.from("caption_context").select("category, content").or(`client_id.is.null,client_id.eq.${clientId}`),
        supabase.from("example_media").select("instruction_text").eq("client_id", clientId).eq("media_type", "text"),
        supabase.from("caption_edits").select("ai_draft, human_final, posts!inner(client_id)")
            .eq("posts.client_id", clientId).order("edited_at", { ascending: false }).limit(10),
    ]);

    const contextBlock = (context || []).map(c => `[${c.category}]\n${c.content}`).join("\n\n");
    const instructionsBlock = (textInstructions || []).map(t => `- ${t.instruction_text}`).join("\n") || "(none on file)";
    const historyBlock = (editHistory || []).length
        ? editHistory.map(e => `AI drafted: "${e.ai_draft}"\nHuman changed it to: "${e.human_final}"`).join("\n\n")
        : "(no edit history yet for this client -- no prior corrections to learn from)";

    const prompt = `You are drafting both the caption AND the on-screen hook text for a real client's social media post.

- "caption" is the full post caption, ready to post as-is.
- "hook" is a short line (aim under 60 characters, it gets burned directly onto the video and needs to be readable at a glance) that resolves or previews the point on-screen rather than only existing in the caption -- don't just repeat the caption's first sentence verbatim if it's long.

Reference material for this client and in general (follow it -- it reflects real research and real past correction patterns, not generic advice):
${contextBlock}

Standing instructions this client has given for every caption going forward:
${instructionsBlock}

Real examples of this client's own past corrections -- notice the pattern and match their actual voice, not a generic one:
${historyBlock}

Raw footage context: this is a ${rawMedia.media_type}${rawMedia.caption_raw ? `, originally sent with this note: "${rawMedia.caption_raw}"` : ""}.

Reply with ONLY raw JSON, no markdown, no explanation, in this exact shape:
{"caption": "...", "hook": "..."}`;

    const result = await callClaude(prompt, 1024);
    if (!result) return { caption: null, hook: null };
    try {
        const parsed = JSON.parse(result);
        return { caption: parsed.caption || null, hook: parsed.hook || null };
    } catch (e) {
        console.error("caption/hook JSON parse failed:", e.message, "-- raw:", result);
        // Fall back to using the raw response as the caption rather than
        // losing the draft entirely over a formatting slip.
        return { caption: result, hook: null };
    }
}

// Turns a raw B-roll clip into an actual reviewable post. Generic across
// every client and every media type on purpose -- Josh was explicit that
// trim/crop/etc. have to be the same tool everywhere, not special-cased per
// company. No platform_account_id yet (nullable) since publishing is parked
// for now -- a post can sit in review before any platform is connected.
app.post("/api/raw-media/:id/create-post", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data: row, error: findErr } = await supabase
        .from("raw_media").select("*").eq("id", req.params.id).single();
    if (findErr || !row) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(row.client_id)) return res.status(403).json({ error: "no access to this client" });

    // Same real gap as the Concepts "Create post from this" guard -- nothing
    // stopped this button from being clicked twice on the same clip,
    // producing two duplicate posts with freshly-redrafted captions each
    // time. raw_media_id is a real FK on posts already (not text matching,
    // so no risk of silently breaking on an edit); force:true overrides on
    // purpose, same convention as the Concepts guard.
    if (!(req.body && req.body.force)) {
        const { data: existingPost } = await supabase
            .from("posts").select("id").eq("raw_media_id", row.id).maybeSingle();
        if (existingPost) {
            return res.status(409).json({ error: "A post was already created from this clip.", existingPostId: existingPost.id });
        }
    }

    const { caption: caption_draft, hook: overlay_text_draft } = await draftCaptionAndHook(row.client_id, row);

    const { data: post, error: insertErr } = await supabase.from("posts").insert({
        client_id: row.client_id,
        raw_media_id: row.id,
        caption_draft,
        overlay_text_draft,
        status: "needs_review",
    }).select().single();
    if (insertErr) return res.status(500).json({ error: insertErr.message });

    res.json({ ok: true, post });
});

// The approval queue -- nothing here publishes until a human flips it to approved.
app.get("/api/posts", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data, error } = await supabase
        .from("posts")
        .select("*, raw_media(storage_path, media_type), clients(name)")
        .in("client_id", clientIds)
        .order("created_at", { ascending: false })
        .limit(LIST_LIMIT);
    if (error) return res.status(500).json({ error: error.message });

    // Flags which posts already have a real scheduled_posts row, same
    // pattern as Concepts' hasPost and Calendar's archived-picker split --
    // lets the Queue tab stop showing a post as "needs attention" once it's
    // actually on the calendar, instead of piling up indefinitely.
    const { data: scheduledRows } = await supabase
        .from("scheduled_posts").select("post_id").in("client_id", clientIds);
    const scheduledPostIds = new Set((scheduledRows || []).map(r => r.post_id));

    // A caption without the clip it goes with isn't reviewable -- sign the
    // URL here so the approval card can actually show the footage. Once a
    // post has a human-trimmed cut, that's what shows -- never the raw clip.
    const showPathFor = (post) => post.finished_media_path || post.edited_media_path || (post.raw_media && post.raw_media.storage_path);
    const urlMap = await signPathsBatch("raw-media", data.map(showPathFor));
    const withUrls = data.map(post => {
        const isScheduled = scheduledPostIds.has(post.id);
        const showPath = showPathFor(post);
        if (!showPath) return { ...post, isScheduled };
        return { ...post, media_url: urlMap[showPath] || null, isScheduled };
    });
    res.json(withUrls);
});

// Delete a post outright -- the raw clip in raw_media is untouched by
// default (it's the reusable B-roll bin), only this post's own edited/
// finished cuts go, since nothing else points at those paths.
// scheduled_posts/caption_edits rows for it are removed by the DB's own
// "on delete cascade", not here.
//
// ?purge=true (2026-11-23, Josh asked for a real "delete it 100%" option
// on top of the above): also wipes the original raw_media clip itself --
// its Storage file and its row, for good, no B-roll fallback. Guarded on
// no OTHER post still pointing at the same raw_media_id, so purging one
// post's clip can't silently break a different post that reused it.
app.delete("/api/posts/:id", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data: row, error: findErr } = await supabase
        .from("posts").select("*").eq("id", req.params.id).single();
    if (findErr || !row) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(row.client_id)) return res.status(403).json({ error: "no access to this company" });

    const ownPaths = [row.edited_media_path, row.finished_media_path].filter(Boolean);
    if (ownPaths.length) {
        const { error: storageErr } = await supabase.storage.from("raw-media").remove(ownPaths);
        if (storageErr) return res.status(500).json({ error: "couldn't delete file: " + storageErr.message });
    }

    let clipPurged = false;
    if (req.query.purge === "true" && row.raw_media_id) {
        const { count: otherUses } = await supabase
            .from("posts").select("*", { count: "exact", head: true })
            .eq("raw_media_id", row.raw_media_id).neq("id", row.id);
        if (!otherUses) {
            const { data: rawRow } = await supabase
                .from("raw_media").select("storage_path").eq("id", row.raw_media_id).maybeSingle();
            if (rawRow && rawRow.storage_path) {
                const { error: rawStorageErr } = await supabase.storage.from("raw-media").remove([rawRow.storage_path]);
                if (rawStorageErr) return res.status(500).json({ error: "couldn't delete the original clip file: " + rawStorageErr.message });
            }
            const { error: rawDbErr } = await supabase.from("raw_media").delete().eq("id", row.raw_media_id);
            if (rawDbErr) return res.status(500).json({ error: "couldn't delete the original clip record: " + rawDbErr.message });
            clipPurged = true;
        }
    }

    const { error: dbErr } = await supabase.from("posts").delete().eq("id", row.id);
    if (dbErr) return res.status(500).json({ error: "couldn't delete record: " + dbErr.message });

    res.json({ ok: true, clipPurged });
});

// Lets Josh fix the caption before approving, right in the Approval Queue --
// writes to caption_final (caption_draft stays untouched as the AI's
// original). Logs the change to caption_edits when the text actually
// changed from the draft -- that table already feeds draftCaptionAndHook's
// "recent human corrections" context on every future draft for this client,
// so this is wiring a human-edit UI onto a learning signal that already existed.
app.post("/api/posts/:id/caption", requireLogin, async (req, res) => {
    const caption = (req.body.caption || "").trim();
    if (!caption) return res.status(400).json({ error: "caption can't be empty" });

    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data: post, error: findErr } = await supabase
        .from("posts").select("id, client_id, caption_draft").eq("id", req.params.id).single();
    if (findErr || !post) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(post.client_id)) return res.status(403).json({ error: "no access to this company" });

    if (post.caption_draft && caption !== post.caption_draft) {
        await supabase.from("caption_edits").insert({
            post_id: post.id, ai_draft: post.caption_draft, human_final: caption, edited_by: req.session.user.id,
        });
    }

    const { error } = await supabase.from("posts").update({ caption_final: caption }).eq("id", post.id);
    if (error) return res.status(500).json({ error: error.message });
    res.json({ ok: true });
});

// Approve a draft -- logs who approved it, flips status, still doesn't
// publish on its own; the scheduler/publisher is a separate follow-up piece.
app.post("/api/posts/:id/approve", requireLogin, async (req, res) => {
    const { error } = await supabase
        .from("posts")
        .update({ status: "approved", approved_by: req.session.user.id })
        .eq("id", req.params.id);
    if (error) return res.status(500).json({ error: error.message });
    res.json({ ok: true });
});

// Bulk version of the above for the queue's "Approve Selected" -- body
// { ids: [...] }, replies { ok, count, approved: [...], skipped: [...] }.
// See bulk-approve.js for the guards.
app.post("/api/posts/bulk-approve", requireLogin, createBulkApproveHandler(supabase, clientsVisibleTo));

// The human-judgment step: picking the section of raw footage that's
// actually usable, and cropping it, happens here -- before any automated
// overlay/hook work touches the clip. Trims via ffmpeg (already installed,
// no extra dependency), writes the cut to its own path so the original raw
// clip is never overwritten, and points the post at the cut via
// edited_media_path.
app.post("/api/posts/:id/trim", requireLogin, async (req, res) => {
    const { start, end, crop } = req.body; // start/end in seconds; crop: {x,y,w,h} in pixels, optional
    if (typeof start !== "number" || typeof end !== "number" || end <= start) {
        return res.status(400).json({ error: "start and end (seconds) are required, end must be after start" });
    }

    const { data: post, error: postErr } = await supabase
        .from("posts").select("*, raw_media(storage_path)").eq("id", req.params.id).single();
    if (postErr || !post) return res.status(404).json({ error: "post not found" });

    const { data: fileBlob, error: dlErr } = await supabase.storage
        .from("raw-media").download(post.raw_media.storage_path);
    if (dlErr) return res.status(500).json({ error: "couldn't fetch source clip: " + dlErr.message });

    const tmpIn = path.join(os.tmpdir(), `trim-in-${Date.now()}.mp4`);
    const tmpOut = path.join(os.tmpdir(), `trim-out-${Date.now()}.mp4`);
    fs.writeFileSync(tmpIn, Buffer.from(await fileBlob.arrayBuffer()));

    const args = ["-y", "-i", tmpIn, "-ss", String(start), "-to", String(end)];
    if (crop && crop.w && crop.h) {
        args.push("-vf", `crop=${crop.w}:${crop.h}:${crop.x || 0}:${crop.y || 0}`);
    }
    args.push("-c:v", "libx264", "-c:a", "aac", tmpOut);

    try {
        await execFileAsync(FFMPEG_BIN, args);
    } catch (e) {
        fs.unlinkSync(tmpIn);
        return res.status(500).json({ error: "ffmpeg failed: " + e.message });
    }

    const editedPath = `${post.client_id}/edited/${post.id}.mp4`;
    const { error: upErr } = await supabase.storage
        .from("raw-media").upload(editedPath, fs.readFileSync(tmpOut), { upsert: true });
    fs.unlinkSync(tmpIn);
    fs.unlinkSync(tmpOut);
    if (upErr) return res.status(500).json({ error: "upload failed: " + upErr.message });

    await supabase.from("posts").update({ edited_media_path: editedPath }).eq("id", post.id);

    const { data: signed } = await supabase.storage.from("raw-media").createSignedUrl(editedPath, 3600);
    res.json({ ok: true, url: signed ? signed.signedUrl : null });
});

// The photo equivalent of trim, above -- same human-picks-the-section idea,
// just spatial instead of time-based. Generic across every client, same as
// trim: this is the one tool every image post uses, not an Axion-Pept-only
// feature. Uses the same ffmpeg binary rather than a separate image library.
app.post("/api/posts/:id/crop-image", requireLogin, async (req, res) => {
    const { x, y, w, h } = req.body;
    if ([x, y, w, h].some(v => typeof v !== "number") || w <= 0 || h <= 0) {
        return res.status(400).json({ error: "x, y, w, h (all numbers) are required" });
    }

    const { data: post, error: postErr } = await supabase
        .from("posts").select("*, raw_media(storage_path, media_type)").eq("id", req.params.id).single();
    if (postErr || !post) return res.status(404).json({ error: "post not found" });
    if (post.raw_media.media_type !== "image") return res.status(400).json({ error: "this post's media isn't an image" });

    const { data: fileBlob, error: dlErr } = await supabase.storage
        .from("raw-media").download(post.raw_media.storage_path);
    if (dlErr) return res.status(500).json({ error: "couldn't fetch source image: " + dlErr.message });

    const tmpIn = path.join(os.tmpdir(), `crop-in-${Date.now()}.jpg`);
    const tmpOut = path.join(os.tmpdir(), `crop-out-${Date.now()}.jpg`);
    fs.writeFileSync(tmpIn, Buffer.from(await fileBlob.arrayBuffer()));

    try {
        await execFileAsync(FFMPEG_BIN, ["-y", "-i", tmpIn, "-vf", `crop=${w}:${h}:${x}:${y}`, tmpOut]);
    } catch (e) {
        fs.unlinkSync(tmpIn);
        return res.status(500).json({ error: "ffmpeg failed: " + e.message });
    }

    const editedPath = `${post.client_id}/edited/${post.id}.jpg`;
    const { error: upErr } = await supabase.storage
        .from("raw-media").upload(editedPath, fs.readFileSync(tmpOut), { upsert: true });
    fs.unlinkSync(tmpIn);
    fs.unlinkSync(tmpOut);
    if (upErr) return res.status(500).json({ error: "upload failed: " + upErr.message });

    await supabase.from("posts").update({ edited_media_path: editedPath }).eq("id", post.id);

    const { data: signed } = await supabase.storage.from("raw-media").createSignedUrl(editedPath, 3600);
    res.json({ ok: true, url: signed ? signed.signedUrl : null });
});

// Escapes a string for ffmpeg's drawtext filter, which treats \, : and '
// as control characters in the filter graph syntax -- not shell escaping,
// this is a different, narrower rule. A literal "%" does NOT need escaping
// here -- the drawtext call below sets expansion=none specifically so %
// (and everything else) renders as plain text with no special handling;
// doubling it to %% (tried first, real bug found in testing) would print
// two percent signs once expansion is off, which is worse, not fixed.
function escapeDrawtext(text) {
    return text.replace(/\\/g, "\\\\").replace(/:/g, "\\:").replace(/'/g, "\u2019");
}

// Real bug found 2026-10-29: this used to be a hardcoded macOS-only system
// font path -- "/System/Library/Fonts/Supplemental/Arial Bold.ttf" -- which
// only exists on Josh's own Mac. Every Finish call on the live Render site
// was failing ("ffmpeg failed: ...") because that path doesn't exist on
// Linux, the same class of bug FFMPEG_BIN/FFPROBE_BIN above already got
// fixed for on 2026-10-19 -- this one just got missed in that pass. Fixed
// by bundling a real font in the repo itself (Liberation Sans Bold, SIL
// Open Font License, metric-compatible with Arial) instead of depending on
// any system font being present on either platform.
const HOOK_FONT = path.join(__dirname, "assets/fonts/LiberationSans-Bold.ttf");

// Greedy word-wrap so the hook text actually fits the frame instead of
// running off both edges -- the bug seen on the first real test. maxChars
// is an estimate (bold sans-serif averages ~0.58x fontsize px per char).
function wrapText(text, maxChars) {
    const words = text.split(" ");
    const lines = [];
    let line = "";
    for (const w of words) {
        const candidate = line ? `${line} ${w}` : w;
        if (candidate.length > maxChars && line) {
            lines.push(line);
            line = w;
        } else {
            line = candidate;
        }
    }
    if (line) lines.push(line);
    return lines;
}

// Burns the hook line onto the clip for real -- the automated step Josh
// asked for, picking up wherever the human-trim step (above) left off.
// Operates on edited_media_path if a trim exists, otherwise the raw clip.
// mute (boolean, Josh's per-post choice, not a hardcoded default) strips
// audio when true; false keeps the clip's original audio track.
app.post("/api/posts/:id/finish", requireLogin, async (req, res) => {
    const { overlayText, mute, backgroundAudioExampleId } = req.body;
    if (!overlayText || !overlayText.trim()) return res.status(400).json({ error: "overlayText is required" });

    const { data: post, error: postErr } = await supabase
        .from("posts").select("*, raw_media(storage_path)").eq("id", req.params.id).single();
    if (postErr || !post) return res.status(404).json({ error: "post not found" });

    // Optional licensed background music, mixed in via ffmpeg -- the track
    // itself just needs to be sitting in the Learning library (Josh uploads
    // his own properly-licensed files there, e.g. from Artlist). Scoped to
    // clients this user can see, same access rule as every other Learning
    // read, and must actually be an audio-type example, not a video/image/text one.
    let bgAudioTmp = null;
    if (backgroundAudioExampleId) {
        const clients = await clientsVisibleTo(req.session.user);
        const clientIds = clients.map(c => c.id);
        const { data: audioEx, error: audioErr } = await supabase
            .from("example_media").select("*").eq("id", backgroundAudioExampleId).single();
        if (audioErr || !audioEx) return res.status(404).json({ error: "background audio not found" });
        if (audioEx.media_type !== "audio") return res.status(400).json({ error: "that Learning item isn't an audio file" });
        if (!clientIds.includes(audioEx.client_id)) return res.status(403).json({ error: "no access to that company's Learning library" });

        const { data: audioBlob, error: dlAudioErr } = await supabase.storage.from("learning-examples").download(audioEx.storage_path);
        if (dlAudioErr) return res.status(500).json({ error: "couldn't fetch background audio: " + dlAudioErr.message });
        bgAudioTmp = path.join(os.tmpdir(), `finish-bgaudio-${Date.now()}.mp3`);
        fs.writeFileSync(bgAudioTmp, Buffer.from(await audioBlob.arrayBuffer()));
    }

    const sourcePath = post.edited_media_path || post.raw_media.storage_path;
    const { data: fileBlob, error: dlErr } = await supabase.storage.from("raw-media").download(sourcePath);
    if (dlErr) {
        if (bgAudioTmp) fs.unlinkSync(bgAudioTmp);
        return res.status(500).json({ error: "couldn't fetch source clip: " + dlErr.message });
    }

    const tmpIn = path.join(os.tmpdir(), `finish-in-${Date.now()}.mp4`);
    const tmpOut = path.join(os.tmpdir(), `finish-out-${Date.now()}.mp4`);
    fs.writeFileSync(tmpIn, Buffer.from(await fileBlob.arrayBuffer()));

    // Phone video frequently carries a rotation tag (e.g. shot in portrait,
    // stored as landscape pixels with rotate=-90) -- ffmpeg auto-rotates on
    // decode, so drawtext actually draws onto the DISPLAYED frame, not the
    // coded one. Reading just stream=width here was the root cause of the
    // real overflow bug: a 1024x576-coded, rotate=-90 clip displays at
    // 576 wide, but the naive probe reported 1024 and sized text for that.
    const { stdout: probeOut } = await execFileAsync(FFPROBE_BIN,
        ["-v", "error", "-select_streams", "v:0",
         "-show_entries", "stream=width,height:stream_side_data=rotation:format=duration",
         "-of", "json", tmpIn]);
    const probeData = JSON.parse(probeOut);
    const stream = probeData.streams[0];
    const rotation = stream.side_data_list && stream.side_data_list[0] ? stream.side_data_list[0].rotation : 0;
    const rotated90 = Math.abs(rotation) === 90 || Math.abs(rotation) === 270;
    const width = (rotated90 ? stream.height : stream.width) || 1080;

    // Reel length rule, per Josh 2026-11-04 (replaced the old fixed 20s
    // loop from 2026-10-19): under 8s loops up to exactly 8s, 8-10s plays
    // once at its own length, over 10s gets cut at 10s. -stream_loop on the
    // source input loops both its video and audio together (so a looped
    // clip's own sync audio stays in sync through every repeat), and is only
    // added when the clip actually needs looping; the global -t is always
    // set so the background-track case still gets a hard cutoff. If the
    // probe can't read a duration, fall back to looping and cutting at 10s.
    const MIN_DURATION = 8;
    const MAX_DURATION = 10;
    const sourceDuration = parseFloat(probeData.format && probeData.format.duration);
    const hasDuration = Number.isFinite(sourceDuration) && sourceDuration > 0;
    const needsLoop = !hasDuration || sourceDuration < MIN_DURATION;
    const TARGET_DURATION = !hasDuration ? MAX_DURATION
        : Math.min(MAX_DURATION, Math.max(MIN_DURATION, sourceDuration));
    const loopArgs = needsLoop ? ["-stream_loop", "-1"] : [];

    const fontsize = Math.max(22, Math.min(48, Math.round(width / 16)));
    const maxChars = Math.floor(width / (fontsize * 0.58));
    const wrapped = wrapText(overlayText.trim(), maxChars).join("\n");

    // Held for the full video now, per Josh 2026-10-19 -- was originally
    // just the first 2.5s matching the reel concepts' "hook, first 2 seconds"
    // spec, but he wants the text staying up the whole time instead.
    //
    // Style redesigned 2026-10-12 per Josh ("not just a black box, something
    // that stands out") and real research on what actually reads on short-form
    // video: white fill is the safest universal contrast, but a flat box read
    // as generic. Swapped the box for a thick colored stroke (construction
    // orange -- fits this content specifically) plus a drop shadow, which is
    // the most consistently recommended "produced" look across sources and
    // still passes the "readable on the worst frame" test a flat box can fail.
    // Vertically centered per Josh 2026-10-19 -- was pinned near the top
    // (y=h*0.12); text_h is ffmpeg drawtext's own rendered-block-height
    // expression, so this centers the whole wrapped block regardless of
    // how many lines it wraps to.
    const HOOK_ACCENT_COLOR = "0xFF6A00"; // construction-cone orange
    // expansion=none: real bug found 2026-10-29 testing the font-path fix
    // below -- a hook line with a literal "%" in it (e.g. "86% of damage
    // claims...", a real drafted hook) crashed the whole filter graph
    // ("Stray % near ..."). drawtext's default expansion mode treats %{...}
    // as a live template directive (current timestamp, etc.), so any bare
    // % gets read as the start of one. Doubling it (%%) -- the usual advice
    // for this error -- did NOT fix it in real testing. expansion=none
    // turns that whole mechanism off, so a literal % (or any other
    // character) just renders as itself, no escaping needed for it at all.
    const drawtext = `drawtext=fontfile='${HOOK_FONT}':text='${escapeDrawtext(wrapped)}':expansion=none:`
        + `fontsize=${fontsize}:fontcolor=white:bordercolor=${HOOK_ACCENT_COLOR}:borderw=5:`
        + `shadowcolor=black@0.7:shadowx=2:shadowy=2:line_spacing=8:`
        + `x=(w-text_w)/2:y=(h-text_h)/2`;

    // Four real cases: with/without a background track, muted or not. Once a
    // second input (the background track) is involved, drawtext has to move
    // into a -filter_complex graph with explicit labeled outputs -- can't mix
    // a plain -vf with a second -i the simple way the no-track case used.
    let ffmpegArgs;
    if (bgAudioTmp) {
        const audioGraph = mute
            // Muted original + background track as the only audio.
            ? `[1:a]anull[aout]`
            // Original audio kept, background mixed in underneath at reduced
            // volume so it doesn't bury spoken audio -- duration=first stops
            // the mix at the video's own length rather than running the full
            // length of the music track.
            : `[1:a]volume=0.2[bg];[0:a][bg]amix=inputs=2:duration=first:dropout_transition=2[aout]`;
        // -shortest doesn't reliably stop the mux here -- the background
        // track's audio pad (anull/amix) never gets an EOF tied to the video
        // stream, so it was encoding the FULL track length regardless of how
        // long the video actually is. -t with a hard duration is the
        // deterministic cutoff; -shortest stays as a backstop. Only the main
        // clip loops (-stream_loop on input 0, when it's under 8s) -- the
        // background track is typically a full song, already well over
        // TARGET_DURATION long, so it doesn't need to repeat too.
        //
        // -preset ultrafast: real bug found 2026-10-29 reproducing a live
        // Finish call against the actual Render deploy (not just locally,
        // where a Mac's CPU hid this completely) -- the request hung for 70+
        // seconds and came back 502, and the post never finished server-side
        // even after. Render's free-tier instance was already sitting near
        // its memory ceiling and has a fraction of a real CPU core; libx264's
        // default "medium" preset re-encoding a full 20s looped clip (the old fixed length) with a
        // drawtext filter was simply too slow to finish before Render's
        // gateway gave up. ultrafast trades some compression efficiency
        // (a somewhat larger output file) for dramatically less CPU time --
        // the right trade for a short social clip, not a mastered file.
        ffmpegArgs = [
            "-y", ...loopArgs, "-i", tmpIn, "-i", bgAudioTmp,
            "-filter_complex", `[0:v]${drawtext}[vout];${audioGraph}`,
            "-map", "[vout]", "-map", "[aout]",
            "-c:v", "libx264", "-preset", "ultrafast", "-c:a", "aac", "-t", String(TARGET_DURATION), "-shortest", tmpOut,
        ];
    } else {
        const audioArgs = mute ? ["-an"] : ["-c:a", "aac"];
        ffmpegArgs = ["-y", ...loopArgs, "-i", tmpIn, "-vf", drawtext, "-c:v", "libx264", "-preset", "ultrafast", ...audioArgs, "-t", String(TARGET_DURATION), tmpOut];
    }

    try {
        // Real bug found 2026-10-29 alongside the ultrafast preset above:
        // this call had no timeout at all. When a request hung long enough
        // that Render's gateway gave up and returned 502, the ffmpeg child
        // process kept running orphaned on the server with nothing waiting
        // on it -- still burning CPU and memory, with repeated retries able
        // to pile up multiple of these at once. A hard timeout means a
        // stuck/too-slow encode gets killed outright instead of lingering
        // and compounding; 90s gives real margin over the ultrafast preset's
        // expected runtime without leaving a runaway process alive for long.
        await execFileAsync(FFMPEG_BIN, ffmpegArgs, { timeout: 90000 });
    } catch (e) {
        fs.unlinkSync(tmpIn);
        if (bgAudioTmp) fs.unlinkSync(bgAudioTmp);
        return res.status(500).json({ error: "ffmpeg failed: " + e.message });
    }
    if (bgAudioTmp) fs.unlinkSync(bgAudioTmp);

    const finishedPath = `${post.client_id}/finished/${post.id}.mp4`;
    const { error: upErr } = await supabase.storage
        .from("raw-media").upload(finishedPath, fs.readFileSync(tmpOut), { upsert: true });
    fs.unlinkSync(tmpIn);
    fs.unlinkSync(tmpOut);
    if (upErr) return res.status(500).json({ error: "upload failed: " + upErr.message });

    await supabase.from("posts")
        .update({ finished_media_path: finishedPath, overlay_text: overlayText.trim(), background_audio_example_id: backgroundAudioExampleId || null })
        .eq("id", post.id);

    const { data: signed } = await supabase.storage.from("raw-media").createSignedUrl(finishedPath, 3600);
    res.json({ ok: true, url: signed ? signed.signedUrl : null });
});

// Learning examples -- reference/inspiration videos Josh uploads for Jarvis
// to actually study (frames + audio), not tied to any one client. Separate
// bucket and table from raw_media on purpose: this isn't footage to post,
// it's material to learn from, visible to every logged-in user regardless
// of which clients they're scoped to.
const exampleUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 500 * 1024 * 1024 } });

app.get("/api/examples", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data, error } = await supabase
        .from("example_media").select("*, clients(name, slug)")
        .in("client_id", clientIds)
        .order("uploaded_at", { ascending: false });
    if (error) return res.status(500).json({ error: error.message });

    const urlMap = await signPathsBatch("learning-examples", data.map(row => row.storage_path));
    const withUrls = data.map(row => ({ ...row, url: row.storage_path ? (urlMap[row.storage_path] || null) : null }));
    res.json(withUrls);
});

// Checks the posted clientId against clients THIS user can actually see --
// never trust a slug/id from the request body alone, same pattern as every
// other client-scoped route in this file.
async function resolveAllowedClient(user, clientId) {
    const clients = await clientsVisibleTo(user);
    return clients.find(c => c.id === clientId) || null;
}

app.post("/api/examples/upload", requireLogin, exampleUpload.single("file"), async (req, res) => {
    if (!req.file) return res.status(400).json({ error: "no file uploaded" });
    const client = await resolveAllowedClient(req.session.user, req.body.clientId);
    if (!client) return res.status(400).json({ error: "pick a valid company" });

    const isVideo = req.file.mimetype.startsWith("video/");
    const isImage = req.file.mimetype.startsWith("image/");
    const isAudio = req.file.mimetype.startsWith("audio/");
    if (!isVideo && !isImage && !isAudio) return res.status(400).json({ error: "only video, image, or audio files" });

    const ext = path.extname(req.file.originalname) || (isVideo ? ".mp4" : isAudio ? ".m4a" : ".jpg");
    const storagePath = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}${ext}`;

    const { error: upErr } = await supabase.storage
        .from("learning-examples").upload(storagePath, req.file.buffer, { contentType: req.file.mimetype });
    if (upErr) return res.status(500).json({ error: "upload failed: " + upErr.message });

    const { data: row, error: dbErr } = await supabase.from("example_media").insert({
        client_id: client.id,
        storage_path: storagePath,
        media_type: isVideo ? "video" : isAudio ? "audio" : "image",
        original_filename: req.file.originalname,
        uploaded_by: req.session.user.id,
    }).select().single();
    if (dbErr) return res.status(500).json({ error: dbErr.message });

    res.json({ ok: true, example: row });
});

// Standing instructions typed directly in -- "use this logo," "stop doing X."
// No file, so reviewed_at is set immediately: there's nothing for Jarvis to
// study, the typed text already IS the directive. draftCaptionAndHook() below pulls
// every one of these in on every single caption draft, unconditionally.
app.post("/api/examples/text-note", requireLogin, async (req, res) => {
    const text = (req.body.text || "").trim();
    if (!text) return res.status(400).json({ error: "no text provided" });
    const client = await resolveAllowedClient(req.session.user, req.body.clientId);
    if (!client) return res.status(400).json({ error: "pick a valid company" });

    const { data: row, error: dbErr } = await supabase.from("example_media").insert({
        client_id: client.id,
        media_type: "text",
        instruction_text: text,
        uploaded_by: req.session.user.id,
        reviewed_at: new Date().toISOString(),
    }).select().single();
    if (dbErr) return res.status(500).json({ error: dbErr.message });

    res.json({ ok: true, example: row });
});

// Talk instead of type, same as Concepts' mic button -- transcribes via
// Whisper (transcribeAudioBuffer, defined below; safe to call here since
// function declarations are hoisted) and saves straight as a standing
// instruction, no audio file kept in Storage.
app.post("/api/examples/record", requireLogin, exampleUpload.single("file"), async (req, res) => {
    if (!req.file) return res.status(400).json({ error: "no audio uploaded" });
    const client = await resolveAllowedClient(req.session.user, req.body.clientId);
    if (!client) return res.status(400).json({ error: "pick a valid company" });

    let text;
    try {
        text = await transcribeAudioBuffer(req.file.buffer);
    } catch (e) {
        return res.status(500).json({ error: "transcription failed: " + e.message });
    }
    if (!text || !text.trim()) return res.status(400).json({ error: "couldn't make out any speech in that recording" });

    const { data: row, error: dbErr } = await supabase.from("example_media").insert({
        client_id: client.id,
        media_type: "text",
        instruction_text: text.trim(),
        uploaded_by: req.session.user.id,
        reviewed_at: new Date().toISOString(),
    }).select().single();
    if (dbErr) return res.status(500).json({ error: dbErr.message });

    res.json({ ok: true, example: row });
});

app.post("/api/examples/:id/notes", requireLogin, async (req, res) => {
    const { notes } = req.body;
    const { error } = await supabase.from("example_media")
        .update({ notes, reviewed_at: new Date().toISOString() })
        .eq("id", req.params.id);
    if (error) return res.status(500).json({ error: error.message });
    res.json({ ok: true });
});

app.delete("/api/examples/:id", requireLogin, async (req, res) => {
    const { data: row, error: findErr } = await supabase
        .from("example_media").select("*").eq("id", req.params.id).single();
    if (findErr || !row) return res.status(404).json({ error: "not found" });

    if (row.storage_path) {
        const { error: storageErr } = await supabase.storage.from("learning-examples").remove([row.storage_path]);
        if (storageErr) return res.status(500).json({ error: "couldn't delete file: " + storageErr.message });
    }

    const { error: dbErr } = await supabase.from("example_media").delete().eq("id", row.id);
    if (dbErr) return res.status(500).json({ error: dbErr.message });
    res.json({ ok: true });
});

// Concepts -- hook/video ideas, scoped per company like Learning. A concept
// can get a video attached two ways: Josh uploads one himself (a screen
// recording, a found clip, whatever), or -- once a stock-footage API key
// exists -- Jarvis searches a real royalty-free library and Josh picks a
// result. No API key configured yet; find-footage is wired to say so plainly
// rather than pretend to work.
const conceptUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 500 * 1024 * 1024 } });

app.get("/api/concepts", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data, error } = await supabase
        .from("concepts").select("*, clients(name, slug)")
        .in("client_id", clientIds)
        .order("created_at", { ascending: false });
    if (error) return res.status(500).json({ error: error.message });

    // Flags which concepts already have a real post sitting in the Approval
    // Queue (or further along), via raw_media.concept_id -- a real FK, added
    // 2026-11-02 after the original text-match version broke: it matched
    // concept.text against raw_media.caption_raw, which silently stopped
    // working the moment a concept's text got edited after its post already
    // existed (exactly what happened fixing the "3-Question Check" concept
    // tonight -- produced two more live duplicate posts before this was
    // caught). concept_id survives text edits since it's just an id.
    const { data: usedRaw } = await supabase
        .from("raw_media").select("concept_id, posts!inner(id)")
        .in("client_id", clientIds).not("concept_id", "is", null);
    const usedConceptIds = new Set((usedRaw || []).map(r => r.concept_id));

    const urlMap = await signPathsBatch("concept-media", data.map(row => row.matched_video_path));
    const withUrls = data.map(row => {
        const hasPost = usedConceptIds.has(row.id);
        if (!row.matched_video_path) return { ...row, url: null, hasPost };
        return { ...row, url: urlMap[row.matched_video_path] || null, hasPost };
    });
    res.json(withUrls);
});

app.post("/api/concepts", requireLogin, async (req, res) => {
    const text = (req.body.text || "").trim();
    if (!text) return res.status(400).json({ error: "no text provided" });
    const client = await resolveAllowedClient(req.session.user, req.body.clientId);
    if (!client) return res.status(400).json({ error: "pick a valid company" });

    const { data: row, error: dbErr } = await supabase.from("concepts").insert({
        client_id: client.id,
        text,
        created_by: req.session.user.id,
    }).select().single();
    if (dbErr) return res.status(500).json({ error: dbErr.message });

    res.json({ ok: true, concept: row });
});

// Record-and-transcribe: Josh talks instead of typing. Audio never gets
// Shared by /api/concepts/record and /api/transcribe-only below. Runs
// through OpenAI's hosted Whisper API, not a local model -- the local
// mlx-whisper path (same one the WhatsApp bot uses) only exists on Josh's
// own Mac, so it hard-failed for anyone using the deployed site from
// anywhere else (confirmed with a real test against production: ENOENT).
// Audio is sent for transcription only, never written to Storage or kept.
async function transcribeAudioBuffer(buffer) {
    const form = new FormData();
    form.append("file", new Blob([buffer]), "recording.webm");
    form.append("model", "whisper-1");
    const resp = await fetch("https://api.openai.com/v1/audio/transcriptions", {
        method: "POST",
        headers: { "Authorization": `Bearer ${process.env.OPENAI_API_KEY}` },
        body: form,
    });
    const data = await resp.json();
    if (data.error) throw new Error(data.error.message);
    return data.text;
}

app.post("/api/concepts/record", requireLogin, conceptUpload.single("file"), async (req, res) => {
    if (!req.file) return res.status(400).json({ error: "no audio uploaded" });
    const client = await resolveAllowedClient(req.session.user, req.body.clientId);
    if (!client) return res.status(400).json({ error: "pick a valid company" });

    let text;
    try {
        text = await transcribeAudioBuffer(req.file.buffer);
    } catch (e) {
        return res.status(500).json({ error: "transcription failed: " + e.message });
    }
    if (!text || !text.trim()) return res.status(400).json({ error: "couldn't make out any speech in that recording" });

    const { data: row, error: dbErr } = await supabase.from("concepts").insert({
        client_id: client.id,
        text: text.trim(),
        created_by: req.session.user.id,
    }).select().single();
    if (dbErr) return res.status(500).json({ error: dbErr.message });

    res.json({ ok: true, concept: row });
});

// Used by the "find footage" search box's mic button -- just returns text,
// doesn't create anything. Reuses the same transcription path as above.
app.post("/api/transcribe-only", requireLogin, conceptUpload.single("file"), async (req, res) => {
    if (!req.file) return res.status(400).json({ error: "no audio uploaded" });
    let text;
    try {
        text = await transcribeAudioBuffer(req.file.buffer);
    } catch (e) {
        return res.status(500).json({ error: "transcription failed: " + e.message });
    }
    if (!text || !text.trim()) return res.status(400).json({ error: "couldn't make out any speech in that recording" });
    res.json({ text: text.trim() });
});

app.post("/api/concepts/:id/upload-video", requireLogin, conceptUpload.single("file"), async (req, res) => {
    if (!req.file) return res.status(400).json({ error: "no file uploaded" });
    if (!req.file.mimetype.startsWith("video/")) return res.status(400).json({ error: "video files only" });

    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data: concept, error: findErr } = await supabase
        .from("concepts").select("*").eq("id", req.params.id).single();
    if (findErr || !concept) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(concept.client_id)) return res.status(403).json({ error: "no access to this company" });

    const ext = path.extname(req.file.originalname) || ".mp4";
    const storagePath = `${concept.id}-${Date.now()}${ext}`;
    const { error: upErr } = await supabase.storage
        .from("concept-media").upload(storagePath, req.file.buffer, { contentType: req.file.mimetype, upsert: true });
    if (upErr) return res.status(500).json({ error: "upload failed: " + upErr.message });

    const { error: dbErr } = await supabase.from("concepts")
        .update({ matched_video_path: storagePath, matched_media_type: "video", matched_video_source: "upload" })
        .eq("id", concept.id);
    if (dbErr) return res.status(500).json({ error: dbErr.message });

    res.json({ ok: true });
});

// Attaches an existing B-roll clip (already sitting in raw_media from
// WhatsApp intake) to a concept instead of uploading something new. Copies
// the file into concept-media rather than just pointing at raw_media's
// path, same reasoning as everywhere else in this build: if the original
// raw_media item later gets deleted, the concept's copy is unaffected.
app.post("/api/concepts/:id/attach-raw-media", requireLogin, async (req, res) => {
    const { rawMediaId } = req.body;
    if (!rawMediaId) return res.status(400).json({ error: "rawMediaId required" });

    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data: concept, error: cErr } = await supabase
        .from("concepts").select("*").eq("id", req.params.id).single();
    if (cErr || !concept) return res.status(404).json({ error: "concept not found" });
    if (!clientIds.includes(concept.client_id)) return res.status(403).json({ error: "no access to this company" });

    const { data: raw, error: rErr } = await supabase
        .from("raw_media").select("*").eq("id", rawMediaId).single();
    if (rErr || !raw) return res.status(404).json({ error: "raw media not found" });
    if (raw.client_id !== concept.client_id) return res.status(400).json({ error: "that clip belongs to a different company than this concept" });

    const { data: fileBlob, error: dlErr } = await supabase.storage.from("raw-media").download(raw.storage_path);
    if (dlErr) return res.status(500).json({ error: "couldn't pull the clip: " + dlErr.message });

    const ext = path.extname(raw.storage_path) || (raw.media_type === "video" ? ".mp4" : ".jpg");
    const storagePath = `${concept.id}-${Date.now()}${ext}`;
    const buffer = Buffer.from(await fileBlob.arrayBuffer());
    const { error: upErr } = await supabase.storage
        .from("concept-media").upload(storagePath, buffer, { contentType: fileBlob.type, upsert: true });
    if (upErr) return res.status(500).json({ error: "upload failed: " + upErr.message });

    const { error: dbErr } = await supabase.from("concepts")
        .update({ matched_video_path: storagePath, matched_media_type: raw.media_type, matched_video_source: "raw-media" })
        .eq("id", concept.id);
    if (dbErr) return res.status(500).json({ error: dbErr.message });

    res.json({ ok: true });
});

// Turns a concept's hook text (often a narrative headline, not a literal
// visual description -- "The Locate Ticket That Never Got Called" isn't
// something a stock library can search on) into real search keywords.
// Fixed 2026-10-28: used to shell out to the `claude` CLI, same real bug
// as draftCaption had -- see callClaude's comment.
async function deriveSearchKeywords(conceptText) {
    const prompt = `Extract 3-6 concise, literal, visual search keywords for finding stock video footage that matches this video concept. Think about what would actually be ON SCREEN, not the headline/angle. Respond with ONLY the keywords, space-separated, nothing else -- no explanation, no punctuation beyond spaces.

Concept: "${conceptText}"`;
    const result = await callClaude(prompt, 256);
    return result || conceptText; // fall back to the raw text rather than fail the whole search
}

// Search only -- returns candidates, doesn't download or attach anything.
// Picking happens separately via pick-footage, same human-approval pattern
// as everything else in this dashboard (nothing gets attached without a
// deliberate click).
app.post("/api/concepts/:id/find-footage", requireLogin, async (req, res) => {
    if (!process.env.PIXABAY_API_KEY) {
        return res.status(501).json({ error: "No Pixabay API key configured on the server yet." });
    }
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data: concept, error: cErr } = await supabase
        .from("concepts").select("*").eq("id", req.params.id).single();
    if (cErr || !concept) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(concept.client_id)) return res.status(403).json({ error: "no access to this company" });

    const typedQuery = (req.body.query || "").trim();
    const query = typedQuery || await deriveSearchKeywords(concept.text);

    const url = `https://pixabay.com/api/videos/?key=${process.env.PIXABAY_API_KEY}&q=${encodeURIComponent(query)}&per_page=8&safesearch=true`;
    let pixabayData;
    try {
        const resp = await fetch(url);
        pixabayData = await resp.json();
    } catch (e) {
        return res.status(500).json({ error: "search request failed: " + e.message });
    }
    if (pixabayData.error) return res.status(500).json({ error: "Pixabay error: " + pixabayData.error });

    const results = (pixabayData.hits || []).map(h => ({
        id: h.id,
        tags: h.tags,
        thumbnail: h.videos.tiny.thumbnail,
        previewUrl: h.videos.tiny.url,
        downloadUrl: h.videos.medium ? h.videos.medium.url : h.videos.small.url,
    }));
    res.json({ query, results });
});

// The actual attach step -- downloads the picked Pixabay clip and copies it
// into concept-media, same pattern as upload and attach-raw-media.
app.post("/api/concepts/:id/pick-footage", requireLogin, async (req, res) => {
    const { downloadUrl, pixabayId } = req.body;
    if (!downloadUrl) return res.status(400).json({ error: "downloadUrl required" });

    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data: concept, error: cErr } = await supabase
        .from("concepts").select("*").eq("id", req.params.id).single();
    if (cErr || !concept) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(concept.client_id)) return res.status(403).json({ error: "no access to this company" });

    let buffer;
    try {
        const resp = await fetch(downloadUrl);
        buffer = Buffer.from(await resp.arrayBuffer());
    } catch (e) {
        return res.status(500).json({ error: "couldn't download the clip: " + e.message });
    }

    const storagePath = `${concept.id}-${Date.now()}-pixabay${pixabayId || ""}.mp4`;
    const { error: upErr } = await supabase.storage
        .from("concept-media").upload(storagePath, buffer, { contentType: "video/mp4", upsert: true });
    if (upErr) return res.status(500).json({ error: "upload failed: " + upErr.message });

    const { error: dbErr } = await supabase.from("concepts")
        .update({ matched_video_path: storagePath, matched_media_type: "video", matched_video_source: "pixabay" })
        .eq("id", concept.id);
    if (dbErr) return res.status(500).json({ error: dbErr.message });

    res.json({ ok: true });
});

// The bridge Josh asked for 2026-10-28: Concepts (idea + attached footage)
// previously dead-ended there -- nothing pushed a concept into the real
// approval/trim/caption/schedule pipeline, which only ever reads from
// raw_media. Rather than special-case posts to also read from the
// concept-media bucket, this copies the concept's video into raw-media as
// a real raw_media row first, matching Josh's standing "same tool
// everywhere" rule -- trim/crop/finish/caption-drafting all already assume
// a post traces back to a raw_media row, so this reuses every one of them
// unmodified instead of building a second code path.
// Reverses create-post-from-concept, for when Josh wants to pull a post out
// of the queue and redo it. Real bug found 2026-11-02 doing this by hand
// repeatedly: creating a brand-new concept from the post's caption every
// time produced several near-duplicate concepts describing the same idea in
// slightly different words, because the caption got freshly re-drafted each
// time instead of recognizing the concept it already came from. This reuses
// an existing concept by exact text match when one exists (attaching this
// post's clip to it only if that concept currently has none), and only
// creates a new concept when there's genuinely nothing to reuse.
app.post("/api/posts/:id/send-back-to-concept", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data: post, error: pErr } = await supabase
        .from("posts").select("*, raw_media(*)").eq("id", req.params.id).single();
    if (pErr || !post) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(post.client_id)) return res.status(403).json({ error: "no access to this company" });

    const text = (post.caption_final || post.caption_draft || "").trim();
    if (!text) return res.status(400).json({ error: "this post has no caption to carry back into a concept" });

    let concept;
    const { data: existing } = await supabase
        .from("concepts").select("*").eq("client_id", post.client_id).eq("text", text).maybeSingle();

    if (existing) {
        concept = existing;
    } else {
        const { data: created, error: cErr } = await supabase.from("concepts").insert({
            client_id: post.client_id, text, created_by: req.session.user.id,
        }).select().single();
        if (cErr) return res.status(500).json({ error: cErr.message });
        concept = created;
    }

    if (!concept.matched_video_path && post.raw_media) {
        const raw = post.raw_media;
        const { data: fileBlob, error: dlErr } = await supabase.storage.from("raw-media").download(raw.storage_path);
        if (dlErr) return res.status(500).json({ error: "couldn't pull the clip: " + dlErr.message });
        const ext = path.extname(raw.storage_path) || (raw.media_type === "video" ? ".mp4" : ".jpg");
        const storagePath = `${concept.id}-${Date.now()}${ext}`;
        const buffer = Buffer.from(await fileBlob.arrayBuffer());
        const { error: upErr } = await supabase.storage
            .from("concept-media").upload(storagePath, buffer, { contentType: fileBlob.type, upsert: true });
        if (upErr) return res.status(500).json({ error: "upload failed: " + upErr.message });
        await supabase.from("concepts")
            .update({ matched_video_path: storagePath, matched_media_type: raw.media_type, matched_video_source: "raw-media" })
            .eq("id", concept.id);
    }

    // Clean up the post itself the same way DELETE /api/posts/:id does.
    const ownPaths = [post.edited_media_path, post.finished_media_path].filter(Boolean);
    if (ownPaths.length) await supabase.storage.from("raw-media").remove(ownPaths);
    await supabase.from("posts").delete().eq("id", post.id);

    // If the post's own raw_media is itself just a copy made for a prior
    // concept->post trip, it's redundant now -- remove it. Genuine original
    // B-roll (source "whatsapp") stays in the reusable bin untouched.
    if (post.raw_media && post.raw_media.source === "concept") {
        await supabase.storage.from("raw-media").remove([post.raw_media.storage_path]);
        await supabase.from("raw_media").delete().eq("id", post.raw_media.id);
    }

    res.json({ ok: true, concept, reused: !!existing });
});

app.post("/api/concepts/:id/create-post", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data: concept, error: cErr } = await supabase
        .from("concepts").select("*").eq("id", req.params.id).single();
    if (cErr || !concept) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(concept.client_id)) return res.status(403).json({ error: "no access to this company" });
    if (!concept.matched_video_path) return res.status(400).json({ error: "attach a video to this concept first" });

    // Real bug caught 2026-11-02: nothing stopped this route from being hit
    // twice on the same concept (an accidental double-click, or re-clicking
    // after forgetting it was already done) -- it silently created a second,
    // freshly-redrafted post sitting right next to the first one in the
    // Approval Queue, reading like two unrelated ideas since the caption
    // gets drafted fresh each time. Block by default once a post traceably
    // exists from this exact concept; req.body.force lets it through
    // on purpose (e.g. the same clip posted with two different captions).
    //
    // Checked via raw_media.concept_id (a real FK), not text matching --
    // the first version of this guard matched concept.text against
    // raw_media.caption_raw and broke silently the moment a concept got
    // text-edited after its post already existed (produced two more live
    // duplicates the same night this guard shipped, before concept_id did).
    if (!(req.body && req.body.force)) {
        const { data: priorRaw } = await supabase.from("raw_media")
            .select("id, posts(id)")
            .eq("concept_id", concept.id);
        const existingPost = (priorRaw || []).flatMap(r => r.posts || []).find(Boolean);
        if (existingPost) {
            return res.status(409).json({ error: "A post was already created from this concept.", existingPostId: existingPost.id });
        }
    }

    const { data: fileBlob, error: dlErr } = await supabase.storage
        .from("concept-media").download(concept.matched_video_path);
    if (dlErr) return res.status(500).json({ error: "couldn't pull the concept's video: " + dlErr.message });

    const ext = path.extname(concept.matched_video_path) || (concept.matched_media_type === "image" ? ".jpg" : ".mp4");
    const storagePath = `${concept.client_id}/from-concept-${concept.id}-${Date.now()}${ext}`;
    const buffer = Buffer.from(await fileBlob.arrayBuffer());
    const { error: upErr } = await supabase.storage
        .from("raw-media").upload(storagePath, buffer, { contentType: fileBlob.type, upsert: true });
    if (upErr) return res.status(500).json({ error: "copy into raw media failed: " + upErr.message });

    const { data: rawRow, error: rawErr } = await supabase.from("raw_media").insert({
        client_id: concept.client_id,
        storage_path: storagePath,
        media_type: concept.matched_media_type || "video",
        source: "concept",
        concept_id: concept.id,
        caption_raw: concept.text,
    }).select().single();
    if (rawErr) return res.status(500).json({ error: rawErr.message });

    const { caption: caption_draft, hook: overlay_text_draft } = await draftCaptionAndHook(concept.client_id, rawRow);

    const { data: post, error: insertErr } = await supabase.from("posts").insert({
        client_id: concept.client_id,
        raw_media_id: rawRow.id,
        caption_draft,
        overlay_text_draft,
        status: "needs_review",
    }).select().single();
    if (insertErr) return res.status(500).json({ error: insertErr.message });

    res.json({ ok: true, post, raw_media: rawRow });
});

// Pulls real, live context for the client -- caption_context (same table
// draftCaption reads, see its comment above), this client's standing
// Learning-tab instructions, and existing concepts (to avoid writing
// duplicates) -- then asks Claude for N new ones and inserts them for real.
app.post("/api/concepts/generate", requireLogin, async (req, res) => {
    const client = await resolveAllowedClient(req.session.user, req.body.clientId);
    if (!client) return res.status(400).json({ error: "pick a valid company" });
    const count = Math.min(Math.max(parseInt(req.body.count, 10) || 5, 1), 12);

    // caption_context, not the old hardcoded CLIENT_MARKETING_CONTEXT/
    // SHARED_PERFORMANCE_LEARNINGS constants -- those were a second,
    // drifting copy of the exact same reference text draftCaption already
    // reads from the DB. Consolidated 2026-10-28 while fixing the CLI bug
    // below, same reasoning Josh gave for making caption_context DB-backed
    // in the first place: one source of truth, editable without a redeploy.
    const [{ data: context }, { data: instructions }, { data: existing }] = await Promise.all([
        supabase.from("caption_context").select("category, content").or(`client_id.is.null,client_id.eq.${client.id}`),
        supabase.from("example_media").select("instruction_text").eq("client_id", client.id).eq("media_type", "text"),
        supabase.from("concepts").select("text").eq("client_id", client.id),
    ]);

    const contextBlock = (context || []).map(c => `[${c.category}]\n${c.content}`).join("\n\n") || "(no reference material on file yet for this company.)";
    const standingInstructions = (instructions || []).map(i => `- ${i.instruction_text}`).join("\n") || "(none yet)";
    const existingHooks = (existing || []).map(c => `- ${c.text.slice(0, 80)}`).join("\n") || "(none yet)";

    const prompt = `You're writing ${count} new short-form video hook/concept ideas for ${client.name}'s social content. Each one should be a single paragraph: a specific, curiosity-driven hook line plus a one-sentence description of the concept/angle. Ground every idea in the real context below -- don't invent generic marketing fluff.

Reference material for this company and in general:
${contextBlock}

Standing rules this company has set (never violate these):
${standingInstructions}

Hooks that already exist -- do NOT repeat these angles, write genuinely different ones:
${existingHooks}

Respond with ONLY the ${count} new concepts, one per line, nothing else -- no numbering, no headers, no explanation.`;

    const result = await callClaude(prompt, 4096);
    if (!result) return res.status(500).json({ error: "generation failed -- no response from Claude" });
    const lines = result.split("\n").map(l => l.trim()).filter(Boolean);

    const inserted = [];
    for (const text of lines) {
        const { data: row, error } = await supabase.from("concepts").insert({
            client_id: client.id, text, created_by: req.session.user.id,
        }).select().single();
        if (!error) inserted.push(row);
    }
    res.json({ ok: true, concepts: inserted });
});

app.put("/api/concepts/:id", requireLogin, async (req, res) => {
    const text = (req.body.text || "").trim();
    if (!text) return res.status(400).json({ error: "text can't be empty" });

    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data: concept, error: findErr } = await supabase
        .from("concepts").select("*").eq("id", req.params.id).single();
    if (findErr || !concept) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(concept.client_id)) return res.status(403).json({ error: "no access to this company" });

    const { error: dbErr } = await supabase.from("concepts").update({ text }).eq("id", concept.id);
    if (dbErr) return res.status(500).json({ error: dbErr.message });
    res.json({ ok: true });
});

app.delete("/api/concepts/:id", requireLogin, async (req, res) => {
    const clients = await clientsVisibleTo(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data: concept, error: findErr } = await supabase
        .from("concepts").select("*").eq("id", req.params.id).single();
    if (findErr || !concept) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(concept.client_id)) return res.status(403).json({ error: "no access to this company" });

    if (concept.matched_video_path) {
        await supabase.storage.from("concept-media").remove([concept.matched_video_path]);
    }
    const { error: dbErr } = await supabase.from("concepts").delete().eq("id", concept.id);
    if (dbErr) return res.status(500).json({ error: dbErr.message });
    res.json({ ok: true });
});

// Calendar -- scheduling, not publishing. A post (already approved/finished)
// gets a date, a time, and a set of platforms checked -- one row per
// platform, matching the real-world shape of a multi-platform publish job
// even though the actual publish step itself is still parked.
app.get("/api/scheduled-posts", requireLogin, async (req, res) => {
    const clients = await clientsWithCalendarAccess(req.session.user);
    const clientIds = clients.map(c => c.id);

    const { data, error } = await supabase
        .from("scheduled_posts")
        .select("*, clients(name, slug), posts(caption_draft, caption_final, finished_media_path, edited_media_path, raw_media_id)")
        .in("client_id", clientIds)
        .order("scheduled_date", { ascending: true });
    if (error) return res.status(500).json({ error: error.message });
    res.json(data);
});

app.post("/api/scheduled-posts", requireLogin, async (req, res) => {
    const { postId, date, time, platforms } = req.body;
    if (!postId || !date || !time || !Array.isArray(platforms) || !platforms.length) {
        return res.status(400).json({ error: "postId, date, time, and at least one platform are required" });
    }

    const { data: post, error: postErr } = await supabase
        .from("posts").select("id, client_id").eq("id", postId).single();
    if (postErr || !post) return res.status(404).json({ error: "post not found" });

    const clients = await clientsWithCalendarAccess(req.session.user);
    const clientIds = clients.map(c => c.id);
    if (!clientIds.includes(post.client_id)) return res.status(403).json({ error: "no Calendar access for this company" });

    const rows = platforms.map(platform => ({
        post_id: post.id, client_id: post.client_id, scheduled_date: date,
        scheduled_time: time, platform, created_by: req.session.user.id,
    }));
    const { data, error } = await supabase.from("scheduled_posts").insert(rows).select();
    if (error) return res.status(500).json({ error: error.message });

    // Josh asked 2026-11-02 to drop the separate manual "Send" click --
    // hitting Schedule now hands every platform straight to upload-post.com
    // right away (upload-post.com itself still holds the file and fires it
    // at scheduled_date -- this isn't publishing early, just skipping the
    // extra click). Each platform sends independently so one failing
    // doesn't block the others; results go back in the response so the UI
    // can show exactly what did and didn't go through, not just "Scheduled."
    const sendResults = await Promise.all(data.map(row => sendScheduledPostToUploadPost(row.id)));
    res.json({ ok: true, scheduled: data, sendResults });
});

app.delete("/api/scheduled-posts/:id", requireLogin, async (req, res) => {
    const clients = await clientsWithCalendarAccess(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data: row, error: findErr } = await supabase
        .from("scheduled_posts").select("*").eq("id", req.params.id).single();
    if (findErr || !row) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(row.client_id)) return res.status(403).json({ error: "no Calendar access for this company" });

    const { error } = await supabase.from("scheduled_posts").delete().eq("id", row.id);
    if (error) return res.status(500).json({ error: error.message });
    res.json({ ok: true });
});

// Organic social publishing via upload-post.com -- the actual "post it live"
// step that was parked since day one of this build. Built against their
// real API per their documented behavior, but genuinely untested end to end:
// there's no UPLOAD_POST_API_KEY configured yet, and none of this can be
// verified without Josh's own account + a real connected platform profile.
//
// Deliberately scheduling-only, never immediate-publish: per upload-post's
// own documented findings, TikTok specifically can land as a live public
// post OR a private inbox draft on the exact same clean file, totally
// unpredictably, with NO API takedown if it goes live wrong. scheduled_date
// is the one mechanism confirmed to reliably hold rather than fire -- so
// this route requires one, it will not publish anything the moment it's
// called. Josh said explicitly tonight: nothing posts without him seeing it
// land correctly first.
// Shared by the manual "Send" button and the auto-send-on-schedule path
// below. Real bug caught 2026-11-02: the original version only checked
// result.error in the JSON body to decide success/failure -- never checked
// the HTTP status, and never required a real job id back. A real live test
// (scheduling for a time that had already passed) came back without an
// `error` field and without a usable id, and this logic happily marked it
// "scheduled" anyway -- three posts that never actually reached
// upload-post.com at all, confirmed against their own upload history, sat
// in our DB reading as successfully sent. Now: any non-2xx status, any
// `error` field, OR a missing request_id all count as failure.
// Real gap caught 2026-11-23: several failure paths below returned an
// error to the caller but never wrote anything back to scheduled_posts.
// The immediate "Scheduled, but X/Y sent" toast is the only place that
// error ever showed -- gone the moment the page is left or reloaded,
// after which the Calendar just shows a bare "Send" button forever with
// no sign anything ever went wrong. Every real failure now persists a
// "failed" status + the actual reason, so the Calendar can show it.
async function markSendFailed(scheduledPostId, platform, msg) {
    await supabase.from("scheduled_posts")
        .update({ upload_post_status: "failed", upload_post_error: msg })
        .eq("id", scheduledPostId);
    return { id: scheduledPostId, ok: false, error: msg, platform };
}

async function sendScheduledPostToUploadPost(scheduledPostId) {
    if (!process.env.UPLOAD_POST_API_KEY) {
        return markSendFailed(scheduledPostId, undefined, "No upload-post.com API key configured yet.");
    }

    const { data: sched, error: sErr } = await supabase
        .from("scheduled_posts").select("*, posts(finished_media_path, edited_media_path, caption_draft, caption_final, raw_media_id)")
        .eq("id", scheduledPostId).single();
    if (sErr || !sched) return { id: scheduledPostId, ok: false, error: "scheduled post not found" };

    // Real bug caught 2026-10-20: nothing stopped this from being called
    // twice for the same scheduled post -- fired an actual duplicate live
    // post to 811 Assist's real Facebook page. Once a send has genuinely
    // succeeded, refuse to resend rather than hitting the API again.
    if (sched.upload_post_status === "scheduled") {
        return { id: scheduledPostId, ok: false, error: "already sent successfully -- refusing to send again", platform: sched.platform };
    }

    let mediaPath = sched.posts.finished_media_path || sched.posts.edited_media_path;
    // Fix 2026-11-09: reels rendered and finished OUTSIDE the dashboard
    // (own captions/music burned in) come in via Concepts -> Create Post,
    // which saves them only as a raw_media clip with source "concept". They
    // must not be re-Finished here, so treat that uploaded video as the
    // finished video instead of refusing to send.
    if (!mediaPath && sched.posts.raw_media_id) {
        const { data: raw } = await supabase
            .from("raw_media").select("storage_path, source, media_type")
            .eq("id", sched.posts.raw_media_id).maybeSingle();
        if (raw && raw.source === "concept" && raw.storage_path && raw.media_type !== "image") {
            mediaPath = raw.storage_path;
        }
    }
    if (!mediaPath) {
        return markSendFailed(scheduledPostId, sched.platform, "this post has no finished video yet -- trim/crop + Finish it first");
    }

    const { data: account } = await supabase
        .from("platform_accounts").select("*")
        .eq("client_id", sched.client_id).eq("platform", sched.platform).maybeSingle();
    if (!account || !account.upload_post_profile) {
        return markSendFailed(scheduledPostId, sched.platform, `no upload-post profile connected yet for ${sched.platform}`);
    }

    const { data: fileBlob, error: dlErr } = await supabase.storage.from("raw-media").download(mediaPath);
    if (dlErr) {
        return markSendFailed(scheduledPostId, sched.platform, "couldn't fetch the finished video: " + dlErr.message);
    }

    // YouTube rejects a title over 100 characters -- caught 2026-11-30
    // when a real send failed with a 240-character caption. Every other
    // platform here takes a much longer caption, so this only clips for
    // YouTube specifically, not the shared caption text itself.
    let title = sched.posts.caption_final || sched.posts.caption_draft || "";
    if (sched.platform === "youtube" && title.length > 100) title = title.slice(0, 100);
    const form = new FormData();
    form.append("user", account.upload_post_profile);
    form.append("platform[]", sched.platform);
    form.append("video", fileBlob, "post.mp4");
    form.append("title", title);
    form.append("scheduled_date", `${sched.scheduled_date}T${sched.scheduled_time}:00`);
    form.append("timezone", "America/Chicago");

    let resp, result;
    try {
        resp = await fetch("https://api.upload-post.com/api/upload", {
            method: "POST",
            headers: { "Authorization": `Apikey ${process.env.UPLOAD_POST_API_KEY}` },
            body: form,
        });
        result = await resp.json();
    } catch (e) {
        return markSendFailed(scheduledPostId, sched.platform, "upload-post request failed: " + e.message);
    }

    if (!resp.ok || result.error || !result.request_id) {
        const msg = result.error || result.message || `upload-post returned ${resp.status} with no usable request id`;
        return markSendFailed(scheduledPostId, sched.platform, msg);
    }

    await supabase.from("scheduled_posts")
        .update({ upload_post_job_id: result.request_id, upload_post_status: "scheduled" })
        .eq("id", sched.id);
    return { id: scheduledPostId, ok: true, platform: sched.platform, result };
}

app.post("/api/scheduled-posts/:id/send-to-upload-post", requireLogin, async (req, res) => {
    const clients = await clientsWithCalendarAccess(req.session.user);
    const clientIds = clients.map(c => c.id);
    const { data: sched } = await supabase.from("scheduled_posts").select("client_id").eq("id", req.params.id).single();
    if (!sched) return res.status(404).json({ error: "not found" });
    if (!clientIds.includes(sched.client_id)) return res.status(403).json({ error: "no Calendar access for this company" });

    const result = await sendScheduledPostToUploadPost(req.params.id);
    if (!result.ok) return res.status(result.error && result.error.includes("already sent") ? 409 : 500).json({ error: result.error });
    res.json({ ok: true, result: result.result });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`content-dashboard listening on ${port}`));
