// Regression test for the fresh-login race (2026-11-28 / fixed 2026-11-29):
// a request sent the instant a login response arrives must already be
// logged in. Uses the real express-session + the real login handler from
// auth.js, with a session store whose writes are deliberately slow (like a
// remote Postgres round trip), and fires the follow-up request as soon as
// the login response HEADERS arrive -- exactly what the browser does,
// since index.html's login() awaits fetch() but never reads the body.
// Run: npm test
const test = require("node:test");
const assert = require("node:assert");
const http = require("http");
const crypto = require("crypto");
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const { sessionOptions, requireLogin, createLoginHandler } = require("../auth");

const WRITE_DELAY_MS = 250;
const PASSWORD = crypto.randomBytes(12).toString("hex");

class SlowStore extends session.MemoryStore {
    constructor({ fail = false } = {}) { super(); this.fail = fail; }
    set(sid, sess, cb) {
        setTimeout(() => this.fail ? cb(new Error("store down")) : super.set(sid, sess, cb), WRITE_DELAY_MS);
    }
}

async function startApp({ store, loginHandler }) {
    const hash = await bcrypt.hash(PASSWORD, 4);
    const fakeUser = { id: "u1", email: "test@example.com", name: "Test", role: "staff", password_hash: hash };
    const app = express();
    app.use(express.json());
    app.use(session(sessionOptions(store, "test-secret")));
    app.post("/api/login", loginHandler || createLoginHandler(async email => email === fakeUser.email ? fakeUser : null));
    app.get("/api/me", requireLogin, (req, res) => res.json(req.session.user));
    const server = app.listen(0);
    await new Promise(r => server.once("listening", r));
    return { server, port: server.address().port };
}

function request(port, method, path, { body, cookie } = {}) {
    return new Promise((resolve, reject) => {
        const data = body ? JSON.stringify(body) : null;
        const req = http.request({ port, method, path, agent: false, headers: {
            ...(data && { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) }),
            ...(cookie && { Cookie: cookie }),
        } }, resolve);
        req.on("error", reject);
        req.end(data);
    });
}

function readBody(res) {
    return new Promise(resolve => { let b = ""; res.on("data", c => b += c); res.on("end", () => resolve(b)); });
}

// Login, then call /api/me the moment headers arrive (body not yet read).
async function loginThenImmediateCall(port) {
    const login = await request(port, "POST", "/api/login", { body: { email: "test@example.com", password: PASSWORD } });
    const cookie = (login.headers["set-cookie"] || []).map(c => c.split(";")[0]).join("; ");
    const mePromise = request(port, "GET", "/api/me", { cookie });
    const [loginBody, me] = await Promise.all([readBody(login), mePromise]);
    return { loginStatus: login.statusCode, loginBody, cookie, meStatus: me.statusCode, meBody: await readBody(me) };
}

test("fresh login, then an immediate authenticated call succeeds (20 in a row)", async () => {
    const { server, port } = await startApp({ store: new SlowStore() });
    try {
        for (let i = 0; i < 20; i++) {
            const r = await loginThenImmediateCall(port);
            assert.strictEqual(r.loginStatus, 200);
            assert.ok(r.cookie, "login set a session cookie");
            assert.strictEqual(r.meStatus, 200, `try ${i + 1}: immediate call came back ${r.meStatus} ${r.meBody}`);
            assert.strictEqual(JSON.parse(r.meBody).email, "test@example.com");
        }
    } finally { server.close(); }
});

test("control: the old reply-before-save login really does lose this race", async () => {
    // The pre-fix handler, verbatim in shape. If this ever stops failing,
    // the harness above has stopped exercising the race and proves nothing.
    const oldHandler = async (req, res) => {
        req.session.user = { id: "u1", email: "test@example.com", name: "Test", role: "staff" };
        res.json({ ok: true, user: req.session.user });
    };
    const { server, port } = await startApp({ store: new SlowStore(), loginHandler: oldHandler });
    try {
        const r = await loginThenImmediateCall(port);
        assert.strictEqual(r.loginStatus, 200);
        assert.strictEqual(r.meStatus, 401);
    } finally { server.close(); }
});

test("a failed session save is a real login error, not a silent ok with a dead cookie", async () => {
    const { server, port } = await startApp({ store: new SlowStore({ fail: true }) });
    try {
        const r = await loginThenImmediateCall(port);
        assert.strictEqual(r.loginStatus, 500);
        assert.strictEqual(r.cookie, "");
        assert.strictEqual(r.meStatus, 401);
    } finally { server.close(); }
});

test("wrong password still gets 401 and no session", async () => {
    const { server, port } = await startApp({ store: new SlowStore() });
    try {
        const res = await request(port, "POST", "/api/login", { body: { email: "test@example.com", password: "nope" } });
        assert.strictEqual(res.statusCode, 401);
        assert.strictEqual(res.headers["set-cookie"], undefined);
        await readBody(res);
    } finally { server.close(); }
});
