// Approval-queue list for GET /api/posts (fix 2027-01-01, "the older post
// thing for 811").
//
// The bug: the route pulled the newest LIST_LIMIT (150) posts across EVERY
// company combined, and the Queue, Calendar picker and Home "need review"
// counts all filtered that one capped list in the browser. Each new daily
// upload pushed the oldest posts past 150, so older approved-but-unscheduled
// 811 posts silently vanished from view (never deleted -- just unreachable)
// and the "approved/already scheduled (N)" count shrank with every upload.
//
// The fix: every post for every visible company, fetched PER COMPANY (so one
// company's volume can never crowd out another's), each company paged with
// .range() until the database hands back an empty page. Paging until empty,
// not until "short page", means a Supabase/PostgREST max-rows cap (1000 by
// default, but configurable lower) can never silently truncate the list.
// Response shape is unchanged: a plain array, newest first.
const PAGE_SIZE = 1000;
const SIGN_BATCH = 500;
const POST_SELECT = "*, raw_media(storage_path, media_type), clients(name)";

// buildQuery() must return a fresh, fully filtered + ordered query each call
// (Supabase builders are single-use). Ordering needs a unique tie-breaker so
// rows can't shift between pages.
async function fetchAllPages(buildQuery, pageSize = PAGE_SIZE) {
    const rows = [];
    for (;;) {
        const { data, error } = await buildQuery().range(rows.length, rows.length + pageSize - 1);
        if (error) throw new Error(error.message);
        if (!data || !data.length) return rows;
        rows.push(...data);
    }
}

const newestFirst = (a, b) =>
    (Date.parse(b.created_at) || 0) - (Date.parse(a.created_at) || 0) || String(b.id).localeCompare(String(a.id));

async function listPostsForClients(supabase, clientIds) {
    const perClient = await Promise.all(clientIds.map(id => fetchAllPages(() => supabase
        .from("posts")
        .select(POST_SELECT)
        .eq("client_id", id)
        .order("created_at", { ascending: false })
        .order("id", { ascending: false }))));
    return perClient.flat().sort(newestFirst);
}

async function scheduledPostIdsFor(supabase, clientIds) {
    const rows = await fetchAllPages(() => supabase
        .from("scheduled_posts")
        .select("post_id")
        .in("client_id", clientIds)
        .order("id", { ascending: true }));
    return new Set(rows.map(r => r.post_id));
}

// Sign in chunks so a long list never becomes one giant Storage request.
async function signInChunks(signPaths, paths) {
    const unique = [...new Set(paths.filter(Boolean))];
    const map = {};
    for (let i = 0; i < unique.length; i += SIGN_BATCH) {
        Object.assign(map, await signPaths(unique.slice(i, i + SIGN_BATCH)));
    }
    return map;
}

// A post with a human-trimmed/finished cut shows that, never the raw clip.
const showPathFor = (post) => post.finished_media_path || post.edited_media_path || (post.raw_media && post.raw_media.storage_path);

// Optional ?client=<slug> narrows to one company (Queue with a company picked,
// Calendar). Without it: every visible company, same as before.
function createListPostsHandler({ supabase, clientsVisibleTo, signPaths }) {
    return async (req, res) => {
        try {
            let clients = await clientsVisibleTo(req.session.user);
            if (req.query && req.query.client) {
                clients = clients.filter(c => c.slug === req.query.client);
                if (!clients.length) return res.status(403).json({ error: "no access to this client" });
            }
            const clientIds = clients.map(c => c.id);
            if (!clientIds.length) return res.json([]);

            const [posts, scheduledIds] = await Promise.all([
                listPostsForClients(supabase, clientIds),
                scheduledPostIdsFor(supabase, clientIds),
            ]);
            const urlMap = await signInChunks(signPaths, posts.map(showPathFor));
            res.json(posts.map(post => {
                const isScheduled = scheduledIds.has(post.id);
                const showPath = showPathFor(post);
                if (!showPath) return { ...post, isScheduled };
                return { ...post, media_url: urlMap[showPath] || null, isScheduled };
            }));
        } catch (err) {
            res.status(500).json({ error: err.message });
        }
    };
}

module.exports = { fetchAllPages, listPostsForClients, scheduledPostIdsFor, createListPostsHandler, PAGE_SIZE, SIGN_BATCH };
