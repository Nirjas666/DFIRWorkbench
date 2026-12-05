import { api, session } from "../../api.js";
import { el, mount, table, fmtTime, act, select, toast, badge, empty } from "../../ui.js";

export async function iocTab(root, inv) {
  const list = el("div");
  const corrBox = el("div");
  const typeSel = select([["", "All types"], "ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "filepath", "mutex"], "");
  const onlyMatches = el("input", { type: "checkbox" });

  async function refresh() {
    const rows = await api.get(`/investigations/${inv.id}/iocs`, { type: typeSel.value });
    const shown = onlyMatches.checked ? rows.filter((r) => r.intel.length) : rows;
    mount(list, table([
      { label: "Type", render: (r) => badge(r.type) },
      { label: "Value", render: (r) => el("code", {}, r.value) },
      { label: "Scope", key: "scope" },
      { label: "Seen", key: "occurrences" },
      { label: "First seen (UTC)", render: (r) => fmtTime(r.first_seen_utc) },
      { label: "Threat intel", render: (r) => (r.intel.length
        ? r.intel.map((m) => el("div", {}, badge(m.disposition, m.disposition === "malicious" ? "sev-high" : "sev-medium"), ` ${m.source} (${m.confidence})`))
        : el("span", { class: "muted" }, "no match")) },
      { label: "Where", render: (r) => el("span", { class: "refs" }, r.source_refs_sample.join("; ")) },
    ], shown, { emptyText: rows.length ? "No indicator matches the filter." : "No indicators yet — click “Extract IOCs” after running analyses." }));
  }

  const extractBtn = el("button", { class: "btn" }, "Extract IOCs from records");
  extractBtn.addEventListener("click", async () => {
    const r = await act(extractBtn, () => api.post(`/investigations/${inv.id}/iocs/extract`));
    if (r) { toast(`${r.indicators_total} indicators (${r.new_indicators} new) from ${r.records_scanned} records`); await refresh(); }
  });
  const corrBtn = el("button", { class: "btn ghost" }, "Correlate with watchlist & other cases");
  corrBtn.addEventListener("click", async () => {
    const r = await act(corrBtn, () => api.post(`/investigations/${inv.id}/iocs/correlate`));
    if (!r) return;
    toast(`${r.matches.length} watchlist match(es); ${r.other_investigations.length} indicator(s) seen in other investigations`);
    mount(corrBox, el("div", { class: "panel" }, el("h2", {}, "Correlation result"),
      el("p", { class: "muted small" }, `Checked ${r.indicators_checked} indicators against ${r.watchlist_size} watchlist entries. Benign/allow-listed hits: ${r.benign_matches}. A match is an indicator that needs context, not proof of compromise.`),
      table([{ label: "Indicator", render: (m) => el("code", {}, m.indicator) }, { label: "Type", key: "type" },
        { label: "Listed by", key: "source" }, { label: "Disposition", key: "disposition" }, { label: "Match", key: "match" },
        { label: "Occurrences", key: "occurrences" }], r.matches, { emptyText: "No watchlist matches." }),
      el("h3", {}, "Seen in other investigations"),
      table([{ label: "Indicator", render: (m) => el("code", {}, m.indicator) }, { label: "Type", key: "type" },
        { label: "Investigations", render: (m) => m.investigations.map((id) => el("div", {}, el("a", { href: `#/inv/${id}` }, id))) }],
      r.other_investigations, { emptyText: "None." })));
    await refresh();
  });
  const mispBtn = el("button", { class: "btn ghost" }, "Look up in MISP…");
  mispBtn.addEventListener("click", async () => {
    const st = await api.get("/misp/status");
    if (!st.configured) return toast("MISP is not configured on the server (DFIR_MISP_URL / DFIR_MISP_KEY).", true);
    if (!window.confirm(`This sends this investigation's non-internal indicator VALUES (no files, no records) to ${st.url}. Continue?`)) return;
    const r = await act(mispBtn, () => api.post(`/investigations/${inv.id}/misp/lookup`, { confirm_send: true }));
    if (r) mount(corrBox, el("div", { class: "panel" }, el("h2", {}, `MISP lookup: ${r.values_sent} values sent`),
      table([{ label: "Value", key: "value" }, { label: "Type", key: "type" }, { label: "Event", key: "event_id" }, { label: "Category", key: "category" }],
        r.hits, { emptyText: "MISP returned no hits." })));
  });
  typeSel.addEventListener("change", refresh);
  onlyMatches.addEventListener("change", refresh);
  mount(root,
    el("div", { class: "panel row" }, session.can("analyst") ? [extractBtn, corrBtn] : null, session.can("lead") ? mispBtn : null,
      el("span", { class: "spacer" }), typeSel, el("label", { class: "inline" }, onlyMatches, "Only intel matches"),
      el("a", { href: "#/watchlist" }, "Manage watchlist →")),
    corrBox, el("div", { class: "panel" }, el("h2", {}, "Indicators observed in this investigation"), list));
  await refresh();
}
