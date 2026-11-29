// Login + session wiring, split out of server.js so it can be tested
// against a real express-session instance without booting the whole app.
const bcrypt = require("bcrypt");

function sessionOptions(store, secret = process.env.SESSION_SECRET) {
    return {
        store,
        secret,
        resave: false,
        saveUninitialized: false,
        cookie: { httpOnly: true, secure: process.env.NODE_ENV === "production" },
    };
}

function requireLogin(req, res, next) {
    if (!req.session.user) return res.status(401).json({ error: "not logged in" });
    next();
}

// Root cause of the "fresh login, next request says not logged in" race
// (seen 2026-11-28, fixed 2026-11-29): when a route just sets
// req.session.user and calls res.json(), express-session flushes the
// headers -- Set-Cookie included -- and all but the last byte of the body
// BEFORE the Postgres store write finishes, holding only the final byte
// until the save lands. The browser's fetch() resolves on headers, and
// index.html's login() never reads the body, so showApp() fires its API
// calls with the new cookie while the session row may not exist yet ->
// 401. Saving explicitly and replying only in the callback means no
// cookie leaves the server until its session is actually stored. It also
// turns a failed save into a real error instead of a silent "ok" with a
// dead cookie.
function createLoginHandler(findUserByEmail) {
    return async (req, res) => {
        const { email, password } = req.body;
        const user = await findUserByEmail(email);
        if (!user || !(await bcrypt.compare(password, user.password_hash))) {
            return res.status(401).json({ error: "invalid email or password" });
        }
        req.session.user = { id: user.id, email: user.email, name: user.name, role: user.role };
        req.session.save(err => {
            if (err) {
                console.error("login: session save failed:", err.message);
                // Un-modify the session so express-session neither sends a
                // cookie nor retries the save behind this error response.
                delete req.session.user;
                return res.status(500).json({ error: "could not start session, try again" });
            }
            res.json({ ok: true, user: req.session.user });
        });
    };
}

module.exports = { sessionOptions, requireLogin, createLoginHandler };
