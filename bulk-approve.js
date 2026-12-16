// Bulk approve for the Approval Queue (Josh asked 2026-12-16): tick several
// reels, approve them all in one go. Same write as the single
// POST /api/posts/:id/approve -- status -> "approved", approved_by -> who
// clicked -- done as ONE update for the whole batch, so approved posts move
// to the Calendar exactly like a single approval does.
//
// Two guards the single route doesn't need (its button only ever renders on
// a needs_review card the user can see), but a batch of raw ids does:
//   - only posts in a company the user can see (clientsVisibleTo)
//   - only posts still in needs_review, so a stale or hand-crafted id list
//     can never flip an already approved/finished/scheduled post.
// Ids that don't pass come back in `skipped`, untouched.
const MAX_BULK_APPROVE = 200;

async function approvePostsBulk(supabase, { ids, userId, allowedClientIds }) {
    if (!ids.length || !allowedClientIds.length) return { approved: [], skipped: ids };
    const { data, error } = await supabase
        .from("posts")
        .update({ status: "approved", approved_by: userId })
        .in("id", ids)
        .in("client_id", allowedClientIds)
        .eq("status", "needs_review")
        .select("id");
    if (error) throw new Error(error.message);
    const approvedSet = new Set((data || []).map(r => r.id));
    return { approved: ids.filter(id => approvedSet.has(id)), skipped: ids.filter(id => !approvedSet.has(id)) };
}

function createBulkApproveHandler(supabase, clientsVisibleTo) {
    return async (req, res) => {
        const raw = req.body && req.body.ids;
        if (!Array.isArray(raw) || !raw.length || !raw.every(id => typeof id === "string" && id)) {
            return res.status(400).json({ error: "ids must be a non-empty array of post ids" });
        }
        const ids = [...new Set(raw)];
        if (ids.length > MAX_BULK_APPROVE) {
            return res.status(400).json({ error: `too many at once (max ${MAX_BULK_APPROVE})` });
        }
        try {
            const clients = await clientsVisibleTo(req.session.user);
            const result = await approvePostsBulk(supabase, {
                ids, userId: req.session.user.id, allowedClientIds: clients.map(c => c.id),
            });
            res.json({ ok: true, count: result.approved.length, ...result });
        } catch (err) {
            res.status(500).json({ error: err.message });
        }
    };
}

module.exports = { approvePostsBulk, createBulkApproveHandler, MAX_BULK_APPROVE };
