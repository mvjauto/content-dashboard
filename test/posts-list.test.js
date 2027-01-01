// GET /api/posts regression tests (2027-01-01): older posts past the old
// global 150 cap must stay reachable per company, with accurate counts.
// Runs against an in-memory fake Supabase that enforces a PostgREST-style
// max-rows cap. Never touches the real database. Run: npm test
const test = require("node:test");
const assert = require("node:assert");
const http = require("http");
const express = require("express");
const { createListPostsHandler, fetchAllPages, PAGE_SIZE } = require("../posts-list");

// Supports the chain the module uses: from().select().eq()/in().order()...range()
function fakeSupabase(tables, { maxRows = 1000 } = {}) {
    const calls = [];
    return {
        calls,
        from(table) {
            const q = { filters: [], orders: [] };
            const b = {
                select() { return b; },
                eq(col, val) { q.filters.push(r => r[col] === val); return b; },
                in(col, vals) { q.filters.push(r => vals.includes(r[col])); return b; },
                order(col, { ascending = true } = {}) { q.orders.push([col, ascending]); return b; },
                async range(from, to) {
                    calls.push([table, from, to]);
                    const rows = (tables[table] || []).filter(r => q.filters.every(f => f(r)));
                    rows.sort((x, y) => {
                        for (const [col, asc] of q.orders) {
                            if (x[col] < y[col]) return asc ? -1 : 1;
                            if (x[col] > y[col]) return asc ? 1 : -1;
                        }
                        return 0;
                    });
                    const n = Math.min(to - from + 1, maxRows);
                    return { data: rows.slice(from, from + n).map(r => ({ ...r })), error: null };
                },
            };
            return b;
        },
    };
}

const A = { id: "A", slug: "811-assist", name: "811 Assist" };
const B = { id: "B", slug: "other-co", name: "Other Co" };
const iso = (minutesAgo) => new Date(Date.UTC(2027, 0, 1) - minutesAgo * 60000).toISOString();
const pad = (n) => String(n).padStart(5, "0");

// 811: 40 old approved posts (6 of them already scheduled), then 20 needs_review.
// Other Co: 300 newer needs_review posts -- more than enough to have pushed
// every 811 post out of the old "newest 150 across all companies" window.
function seed() {
    const posts = [];
    for (let i = 0; i < 40; i++) posts.push({ id: `a-old-${pad(i)}`, client_id: "A", status: "approved", created_at: iso(100000 + i), raw_media: { storage_path: `a/old-${i}.mp4`, media_type: "video" } });
    for (let i = 0; i < 20; i++) posts.push({ id: `a-new-${pad(i)}`, client_id: "A", status: "needs_review", created_at: iso(50000 + i), raw_media: { storage_path: `a/new-${i}.mp4`, media_type: "video" } });
    for (let i = 0; i < 300; i++) posts.push({ id: `b-${pad(i)}`, client_id: "B", status: "needs_review", created_at: iso(i), raw_media: { storage_path: `b/${i}.mp4`, media_type: "video" } });
    // The two example posts from the brief that fell out of view.
    posts.push({ id: "94e8a011-55f0-4715-8c6e-3c0897925e68", client_id: "A", status: "approved", created_at: iso(200000), finished_media_path: "a/finished-1.mp4" });
    posts.push({ id: "d3538f14-0575-4796-bc95-aeb12bb79437", client_id: "A", status: "approved", created_at: iso(200001) });
    const scheduled_posts = Array.from({ length: 6 }, (_, i) => ({ id: `s${i}`, post_id: `a-old-${pad(i)}`, client_id: "A" }));
    return { posts, scheduled_posts };
}

async function startApp(sb, visible = [A, B]) {
    const signCalls = [];
    const signPaths = async (paths) => { signCalls.push(paths.length); return Object.fromEntries(paths.map(p => [p, `signed:${p}`])); };
    const app = express();
    app.use((req, res, next) => { req.session = { user: { id: "u1", role: "owner" } }; next(); });
    app.get("/api/posts", createListPostsHandler({ supabase: sb, clientsVisibleTo: async () => visible, signPaths }));
    const server = app.listen(0);
    await new Promise(r => server.once("listening", r));
    return { server, signCalls };
}

function get(port, path) {
    return new Promise((resolve, reject) => {
        http.get({ port, path, agent: false }, res => {
            let b = ""; res.on("data", c => b += c);
            res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(b) }));
        }).on("error", reject);
    });
}

// Same split index.html's loadPosts()/loadCalendar() use.
const queueSplit = (posts) => ({
    active: posts.filter(p => p.status === "needs_review" && !p.isScheduled),
    archived: posts.filter(p => p.status !== "needs_review" || p.isScheduled),
});
const calendarEligible = (posts) => posts.filter(p => (p.status === "approved" || p.finished_media_path) && !p.isScheduled);

test("older 811 posts beyond the old 150 cap stay reachable; counts are exact", async () => {
    const { server } = await startApp(fakeSupabase(seed()));
    try {
        const r = await get(server.address().port, "/api/posts");
        assert.strictEqual(r.status, 200);
        assert.ok(Array.isArray(r.body), "response stays a plain array");
        assert.strictEqual(r.body.length, 362, "every post for every company, no 150 cap");

        const a = r.body.filter(p => p.client_id === "A");
        assert.strictEqual(a.length, 62);
        const ids = new Set(a.map(p => p.id));
        assert.ok(ids.has("94e8a011-55f0-4715-8c6e-3c0897925e68"));
        assert.ok(ids.has("d3538f14-0575-4796-bc95-aeb12bb79437"));

        const { active, archived } = queueSplit(a);
        assert.strictEqual(active.length, 20, "811 need review");
        assert.strictEqual(archived.length, 42, "811 approved/already scheduled");
        assert.strictEqual(a.filter(p => p.isScheduled).length, 6);
        assert.strictEqual(calendarEligible(a).length, 36, "approved-but-unscheduled picker");
        assert.strictEqual(r.body.filter(p => p.client_id === "B" && p.status === "needs_review").length, 300);

        // Still newest-first overall, and each media path signed.
        for (let i = 1; i < r.body.length; i++) assert.ok(r.body[i - 1].created_at >= r.body[i].created_at);
        assert.strictEqual(a.find(p => p.id === "94e8a011-55f0-4715-8c6e-3c0897925e68").media_url, "signed:a/finished-1.mp4");
        assert.strictEqual(a.find(p => p.id === "d3538f14-0575-4796-bc95-aeb12bb79437").media_url, undefined);
    } finally { server.close(); }
});

test("one company's uploads never hide another's: more uploads, 811 count unchanged", async () => {
    const data = seed();
    const sb = fakeSupabase(data);
    const { server } = await startApp(sb);
    try {
        const port = server.address().port;
        const before = queueSplit((await get(port, "/api/posts")).body.filter(p => p.client_id === "A")).archived.length;
        // Simulate three more daily uploads of 6 posts each, for both companies.
        for (let day = 0; day < 3; day++) for (let i = 0; i < 6; i++) {
            data.posts.push({ id: `b-up-${day}-${i}`, client_id: "B", status: "needs_review", created_at: iso(-1 - day * 10 - i) });
            data.posts.push({ id: `a-up-${day}-${i}`, client_id: "A", status: "needs_review", created_at: iso(-1 - day * 10 - i) });
        }
        const after = (await get(port, "/api/posts")).body.filter(p => p.client_id === "A");
        assert.strictEqual(queueSplit(after).archived.length, before, "approved/scheduled count no longer drops by 6 per upload");
        assert.strictEqual(queueSplit(after).active.length, 38);
    } finally { server.close(); }
});

test("?client=<slug> returns every post for just that company", async () => {
    const { server } = await startApp(fakeSupabase(seed()));
    try {
        const port = server.address().port;
        const r = await get(port, "/api/posts?client=811-assist");
        assert.strictEqual(r.status, 200);
        assert.strictEqual(r.body.length, 62);
        assert.ok(r.body.every(p => p.client_id === "A"));
        assert.strictEqual(calendarEligible(r.body).length, 36);

        const denied = await get(port, "/api/posts?client=not-mine");
        assert.strictEqual(denied.status, 403);
    } finally { server.close(); }
});

test("pages past a PostgREST max-rows cap (even one lower than our page size)", async () => {
    const data = seed();
    for (let i = 0; i < 2500; i++) data.posts.push({ id: `a-bulk-${pad(i)}`, client_id: "A", status: "approved", created_at: iso(300000 + i) });
    for (let i = 0; i < 1200; i++) data.scheduled_posts.push({ id: `sb${pad(i)}`, post_id: `a-bulk-${pad(i)}`, client_id: "A" });
    const sb = fakeSupabase(data, { maxRows: 700 });
    const { server, signCalls } = await startApp(sb);
    try {
        const r = await get(server.address().port, "/api/posts?client=811-assist");
        assert.strictEqual(r.body.length, 2562);
        assert.strictEqual(new Set(r.body.map(p => p.id)).size, 2562, "no duplicates across pages");
        assert.strictEqual(r.body.filter(p => p.isScheduled).length, 1206, "scheduled flag survives the cap too");
        assert.ok(sb.calls.filter(c => c[0] === "posts").length > 1, "actually paged");
        assert.ok(signCalls.every(n => n <= 500), "URL signing chunked");
    } finally { server.close(); }
});

test("fetchAllPages surfaces a database error instead of returning a partial list", async () => {
    let n = 0;
    const build = () => ({ range: async () => (++n === 1 ? { data: Array(PAGE_SIZE).fill({}), error: null } : { data: null, error: { message: "db down" } }) });
    await assert.rejects(fetchAllPages(build), /db down/);
});

test("no visible companies means an empty list and no query", async () => {
    const sb = fakeSupabase(seed());
    const { server } = await startApp(sb, []);
    try {
        const r = await get(server.address().port, "/api/posts");
        assert.deepStrictEqual(r.body, []);
        assert.strictEqual(sb.calls.length, 0);
    } finally { server.close(); }
});
