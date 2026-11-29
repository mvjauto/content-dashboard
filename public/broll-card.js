// Per-item B-roll card template, shared by public/client.html (browser) and
// test/broll-download.test.js (Node). Every raw_media row the list endpoint
// returns goes through renderBrollCard(), so every picture and video --
// including ones that arrive after today -- gets its own Download button
// automatically. Nothing about the button lives in the data itself.
//
// Download goes through the dashboard's own login-protected
// /api/raw-media/:id/download route, which streams the original file back
// with Content-Disposition: attachment. Same origin + attachment header is
// what makes iPhone Safari / Android Chrome actually save the file instead
// of opening a preview (the old in-browser blob-fetch of the cross-origin
// Supabase URL was unreliable on phones and on large videos).
(function (root, factory) {
    const api = factory();
    if (typeof module === "object" && module.exports) module.exports = api;
    else Object.assign(root, api);
})(typeof self !== "undefined" ? self : this, function () {
    function escapeAttr(value) {
        return String(value == null ? "" : value)
            .replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/'/g, "&#39;")
            .replace(/</g, "&lt;").replace(/>/g, "&gt;");
    }

    function brollDownloadHref(id) {
        return `/api/raw-media/${encodeURIComponent(id)}/download`;
    }

    function brollDownloadButton(m) {
        const label = m.media_type === "video" ? "Download video" : "Download picture";
        return `<a class="dl-btn" href="${escapeAttr(brollDownloadHref(m.id))}" download data-media-id="${escapeAttr(m.id)}" aria-label="${label}">&#8681; ${label}</a>`;
    }

    // ctx: { client, allClients, attachToConcept }
    function renderBrollCard(m, ctx) {
        const id = escapeAttr(m.id);
        const otherClients = (ctx.allClients || []).filter(c => c.id !== ctx.client.id);
        return `
        <div class="card" data-media-id="${id}">
            ${m.url
                ? (m.media_type === "video"
                    ? `<video data-src="${escapeAttr(m.url)}" controls playsinline></video>`
                    : `<img src="${escapeAttr(m.url)}" loading="lazy">`)
                : "<p>(couldn't load preview)</p>"}
            <div class="actions">
                ${brollDownloadButton(m)}
                ${ctx.attachToConcept
                    ? `<button onclick="attachClip('${id}')">Attach to concept</button>`
                    : `<button onclick="createPost('${id}')">Create Post</button>
                       <button onclick="del('${id}')" style="background:#fde8e8; border:1px solid #e0a0a0; border-radius:4px; padding:4px 10px; cursor:pointer;">Delete</button>`}
            </div>
            <div style="margin-top:8px; padding-top:8px; border-top:1px dashed #ddd;">
                <select id="moveSelect-${id}" style="font-size:12px; padding:4px;">
                    ${otherClients.map(c => `<option value="${escapeAttr(c.id)}">${c.name}</option>`).join("")}
                </select>
                <button onclick="moveClip('${id}')" style="font-size:12px; padding:4px 10px;">Move to company</button>
                <span id="moveMsg-${id}" style="font-size:12px; margin-left:6px;"></span>
            </div>
        </div>`;
    }

    return { renderBrollCard, brollDownloadHref, brollDownloadButton };
});
