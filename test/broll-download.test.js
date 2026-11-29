// Proves the B-roll Download button comes from the list template itself, so
// any newly arrived picture or video gets one automatically -- no data
// migration, no per-row patch. Run: npm test
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { renderBrollCard, brollDownloadHref } = require("../public/broll-card.js");

const client = { id: "client-a", slug: "company-a", name: "Company A" };
const allClients = [client, { id: "client-b", slug: "company-b", name: "Company B" }];

function newItem(media_type, extra = {}) {
    // A brand-new row exactly as it would arrive from intake -- nothing
    // download-related on it.
    const id = crypto.randomUUID();
    return { id, client_id: client.id, media_type, storage_path: `${client.id}/${id}.${media_type === "video" ? "mp4" : "jpg"}`,
             received_at: new Date().toISOString(), url: "https://example.supabase.co/signed/x", ...extra };
}

function downloadLinks(html) {
    return [...html.matchAll(/<a class="dl-btn" href="([^"]+)" download/g)].map(m => m[1]);
}

for (const type of ["video", "image"]) {
    test(`newly added ${type} gets exactly one Download button pointing at the protected route`, () => {
        const m = newItem(type);
        const html = renderBrollCard(m, { client, allClients, attachToConcept: null });
        assert.deepStrictEqual(downloadLinks(html), [`/api/raw-media/${m.id}/download`]);
        assert.match(html, type === "video" ? /Download video/ : /Download picture/);
    });
}

test("Download button still renders when the preview URL failed to sign", () => {
    const m = newItem("video", { url: null });
    assert.strictEqual(downloadLinks(renderBrollCard(m, { client, allClients })).length, 1);
});

test("Download button also renders in attach-to-concept mode", () => {
    const m = newItem("image");
    assert.strictEqual(downloadLinks(renderBrollCard(m, { client, allClients, attachToConcept: "c1" })).length, 1);
});

test("every item in a mixed list gets its own button", () => {
    const items = [newItem("video"), newItem("image"), newItem("video")];
    const html = items.map(m => renderBrollCard(m, { client, allClients })).join("");
    assert.deepStrictEqual(downloadLinks(html), items.map(m => brollDownloadHref(m.id)));
});

test("client.html renders the list through the shared template, with no leftover second download control", () => {
    const page = fs.readFileSync(path.join(__dirname, "..", "public", "client.html"), "utf8");
    assert.match(page, /<script src="\/broll-card\.js"><\/script>/);
    assert.match(page, /media\.map\(m => renderBrollCard\(m, pageCtx\)\)/);
    // Older pages (past the first 150) go through the same template.
    assert.match(page, /appendCards\(page\.media, false\)/);
    assert.doesNotMatch(page, /downloadMedia/);
});
