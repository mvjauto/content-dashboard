// Bulk approve for the Approval Queue -- run against a stubbed Supabase
// client that records every query and fakes the posts table in memory.
// Never touches the real database. Run: npm test
const test = require("node:test");
const assert = require("node:assert");
const http = require("http");
const express = require("express");
const { approvePostsBulk, createBulkApproveHandler, MAX_BULK_APPROVE } = require("../bulk-approve");

// Minimal in-memory stand-in for supabase.from("posts").update().in().eq().select()
function fakeSupabase(rows, { failWith } = {}) {
    const calls = [];
    return {
        calls, rows,
        from(table) {
            const q = { table, filters: [], patch: null };
            const builder = {
                update(patch) { q.patch = patch; return builder; },
                in(col, vals) { q.filters.push(r => vals.includes(r[col])); calls.push(["in", col, vals]); return builder; },
                eq(col, val) { q.filters.push(r => r[col] === val); calls.push(["eq", col, val]); return builder; },
                async select() {
                    calls.push(["update", table, q.patch]);
                    if (failWith) return { data: null, error: { message: failWith } };
                    const hit = rows.filter(r => q.filters.every(f => f(r)));
                    hit.forEach(r => Object.assign(r, q.patch));
                    return { data: hit.map(r => ({ id: r.id })), error: null };
                },
            };
            return builder;
        },
    };
}

const seed = () => [
    { id: "p1", client_id: "A", status: "needs_review", approved_by: null },
    { id: "p2", client_id: "A", status: "needs_review", approved_by: null },
    { id: "p3", client_id: "A", status: "finished", approved_by: "someone" }, // already past review
    { id: "p4", client_id: "B", status: "needs_review", approved_by: null },  // company user can't see
];

test("approves every selected needs_review post with the same fields as single approve", async () => {
    const sb = fakeSupabase(seed());
    const r = await approvePostsBulk(sb, { ids: ["p1", "p2"], userId: "u1", allowedClientIds: ["A"] });
    assert.deepStrictEqual(r, { approved: ["p1", "p2"], skipped: [] });
    assert.deepStrictEqual(sb.rows.slice(0, 2).map(p => [p.status, p.approved_by]), [["approved", "u1"], ["approved", "u1"]]);
    assert.deepStrictEqual(sb.calls.find(c => c[0] === "update"), ["update", "posts", { status: "approved", approved_by: "u1" }]);
});

test("never touches posts already past review or in another company", async () => {
    const sb = fakeSupabase(seed());
    const r = await approvePostsBulk(sb, { ids: ["p1", "p3", "p4"], userId: "u1", allowedClientIds: ["A"] });
    assert.deepStrictEqual(r, { approved: ["p1"], skipped: ["p3", "p4"] });
    assert.deepStrictEqual(sb.rows[2], { id: "p3", client_id: "A", status: "finished", approved_by: "someone" });
    assert.deepStrictEqual(sb.rows[3], { id: "p4", client_id: "B", status: "needs_review", approved_by: null });
});

test("no visible companies means no query at all", async () => {
    const sb = fakeSupabase(seed());
    const r = await approvePostsBulk(sb, { ids: ["p1"], userId: "u1", allowedClientIds: [] });
    assert.deepStrictEqual(r, { approved: [], skipped: ["p1"] });
    assert.strictEqual(sb.calls.length, 0);
});

// --- HTTP handler, mounted on a throwaway express app ---
async function startApp(sb, user = { id: "u1", role: "staff" }) {
    const app = express();
    app.use(express.json());
    app.use((req, res, next) => { req.session = { user }; next(); });
    app.post("/api/posts/bulk-approve", createBulkApproveHandler(sb, async () => [{ id: "A" }]));
    const server = app.listen(0);
    await new Promise(r => server.once("listening", r));
    return server;
}

function post(port, body) {
    return new Promise((resolve, reject) => {
        const data = JSON.stringify(body);
        const req = http.request({ port, method: "POST", path: "/api/posts/bulk-approve", agent: false,
            headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) } }, res => {
            let b = ""; res.on("data", c => b += c); res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(b) }));
        });
        req.on("error", reject);
        req.end(data);
    });
}

test("POST returns count, approved and skipped; duplicate ids collapse", async () => {
    const sb = fakeSupabase(seed());
    const server = await startApp(sb);
    try {
        const r = await post(server.address().port, { ids: ["p1", "p2", "p2", "p4"] });
        assert.strictEqual(r.status, 200);
        assert.deepStrictEqual(r.body, { ok: true, count: 2, approved: ["p1", "p2"], skipped: ["p4"] });
    } finally { server.close(); }
});

test("POST rejects bad input without querying", async () => {
    const sb = fakeSupabase(seed());
    const server = await startApp(sb);
    try {
        const port = server.address().port;
        for (const body of [{}, { ids: [] }, { ids: "p1" }, { ids: [1, 2] }, { ids: [""] },
            { ids: Array.from({ length: MAX_BULK_APPROVE + 1 }, (_, i) => "x" + i) }]) {
            const r = await post(port, body);
            assert.strictEqual(r.status, 400, JSON.stringify(body).slice(0, 60));
        }
        assert.strictEqual(sb.calls.length, 0);
    } finally { server.close(); }
});

test("POST surfaces a database error as 500, nothing reported approved", async () => {
    const sb = fakeSupabase(seed(), { failWith: "db down" });
    const server = await startApp(sb);
    try {
        const r = await post(server.address().port, { ids: ["p1"] });
        assert.strictEqual(r.status, 500);
        assert.deepStrictEqual(r.body, { error: "db down" });
    } finally { server.close(); }
});
