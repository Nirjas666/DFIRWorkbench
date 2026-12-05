import { api, session } from "../api.js";
import { el, mount, table, act, field, select, toast, badge, fmtTime } from "../ui.js";

const TYPES = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "filepath", "mutex"];

export async function intelView(root) {
  const listBox = el("div");
  const filter = select([["", "All types"], ...TYPES], "");
  async function refresh() {
    const rows = await api.get("/watchlist", { type: filter.value });
    mount(listBox, table([
      { label: "Type", render: (r) => badge(r.type) }, { label: "Value", render: (r) => el("code", {}, r.value) },
      { label: "Disposition", render: (r) => badge(r.disposition, r.disposition === "malicious" ? "sev-high" : r.disposition === "benign" ? "st-verified" : "sev-medium") },
      { label: "Confidence", key: "confidence" }, { label: "Source", key: "source" },
      { label: "Tags", render: (r) => r.tags.join(", ") }, { label: "Added", render: (r) => `${r.added_by} · ${fmtTime(r.added_at)}` },
    ], rows.slice().reverse(), { emptyText: "The local IOC database is empty. Add entries, import a CSV/STIX feed, or pull from MISP." }));
  }
  filter.addEventListener("change", refresh);

  const t = select(TYPES, "ipv4");
  const value = el("input", { required: true, maxlength: 2048 });
  const source = el("input", { value: "manual", maxlength: 200 });
  const conf = el("input", { type: "number", min: 0, max: 100, value: 50 });
  const disp = select(["malicious", "suspicious", "benign"], "malicious");
  const desc = el("input", { maxlength: 4000 });
  const tags = el("input", { placeholder: "comma-separated, e.g. T1105, c2" });
  const add = el("button", { class: "btn", type: "submit" }, "Add to watchlist");
  const form = el("form", { class: "panel grid" }, el("h2", {}, "Add indicator"),
    el("div", { class: "row" }, field("Type", t), field("Value (defanged input is accepted)", value), field("Source", source)),
    el("div", { class: "row" }, field("Confidence (0-100)", conf), field("Disposition", disp), field("Description", desc), field("Tags", tags)), add);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await act(add, () => api.post("/watchlist", { ioc_type: t.value, value: value.value, source: source.value,
      confidence: Number(conf.value), disposition: disp.value, description: desc.value,
      tags: tags.value.split(",").map((x) => x.trim()).filter(Boolean) }));
    if (r) { toast(r.added ? "Indicator added" : "Already in the watchlist from this source"); value.value = ""; await refresh(); }
  });

  const file = el("input", { type: "file", accept: ".csv,.json,text/csv,application/json" });
  const kind = select([["csv", "CSV (type,value,confidence,disposition,description,tags)"], ["stix", "STIX 2.1 bundle (JSON)"]], "csv");
  const fsource = el("input", { value: "feed", maxlength: 200 });
  const imp = el("button", { class: "btn ghost", type: "submit" }, "Import feed");
  const impResult = el("div");
  const impForm = el("form", { class: "panel grid" }, el("h2", {}, "Import threat-intel feed"),
    el("div", { class: "row" }, field("File", file), field("Format", kind), field("Source name (CSV)", fsource)), imp, impResult);
  impForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!file.files[0]) return toast("Choose a file", true);
    const r = await act(imp, () => api.upload("/watchlist/import", file.files[0], { kind: kind.value, source: fsource.value },
      kind.value === "csv" ? "text/csv" : "application/json"));
    if (r) {
      toast(`Imported ${r.added} new indicator(s); ${r.duplicates} duplicate(s)`);
      mount(impResult, r.rejected.length ? el("details", {}, el("summary", {}, `${r.rejected.length} entries skipped`),
        el("ul", { class: "small" }, r.rejected.slice(0, 100).map((x) => el("li", {}, x)))) : null);
      await refresh();
    }
  });

  const misp = await api.get("/misp/status");
  const days = el("input", { type: "number", min: 1, max: 3650, value: 30 });
  const mtags = el("input", { placeholder: "optional tag filter, e.g. tlp:green" });
  const pull = el("button", { class: "btn ghost" }, "Pull from MISP");
  pull.addEventListener("click", async () => {
    const r = await act(pull, () => api.post("/misp/pull", { days: Number(days.value), tags: mtags.value ? [mtags.value] : null }));
    if (r) { toast(`MISP: ${r.added} added, ${r.duplicates} duplicates, ${r.rejected.length} unsupported`); await refresh(); }
  });
  const mispPanel = el("div", { class: "panel grid" }, el("h2", {}, "MISP"),
    misp.configured
      ? [el("p", { class: "small muted" }, `Connected to ${misp.url} (TLS verify: ${misp.verify_tls}). Pulling only downloads attributes; nothing is sent except the search filters.`),
        el("div", { class: "row" }, field("Last N days", days), field("Tag", mtags), pull)]
      : el("p", { class: "muted" }, misp.hint));

  const lead = session.can("lead");
  mount(root, el("h1", {}, "Threat intelligence"),
    lead ? el("div", { class: "grid cols-2" }, form, impForm) : el("p", { class: "muted" }, "Only leads can change the watchlist."),
    lead ? mispPanel : null,
    el("div", { class: "panel" }, el("div", { class: "row" }, el("h2", {}, "Local IOC database"), el("span", { class: "spacer" }), filter), listBox));
  await refresh();
}
