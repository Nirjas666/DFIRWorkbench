import { api, session } from "../../api.js";
import { el, mount, table, status, fmtTime, fmtBytes, act, field, select, toast, empty } from "../../ui.js";

const TYPES = ["file", "log", "evtx", "registry_hive", "pcap", "memory_image", "disk_image", "document", "other"];

export async function evidenceTab(root, inv) {
  const detail = el("div");
  const listBox = el("div");

  async function refresh() {
    const evs = await api.get(`/investigations/${inv.id}/evidence`);
    mount(listBox, table([
      { label: "Name", key: "original_filename" },
      { label: "Type", key: "evidence_type" },
      { label: "Size", render: (r) => fmtBytes(r.size_bytes) },
      { label: "Status", render: (r) => status(r.status) },
      { label: "Custodian", key: "current_custodian" },
      { label: "Acquired (UTC)", render: (r) => fmtTime(r.acquired_at) },
      { label: "SHA-256", render: (r) => el("code", {}, `${r.sha256.slice(0, 20)}…`) },
    ], evs, { emptyText: "No evidence yet. Upload a file above.", onRow: (r, tr) => {
      listBox.querySelectorAll("tr.selected").forEach((x) => x.classList.remove("selected"));
      tr.classList.add("selected");
      showDetail(r.id);
    } }));
  }

  async function showDetail(id) {
    const ev = await api.get(`/evidence/${id}`);
    const verifyBtn = el("button", { class: "btn small" }, "Verify integrity");
    verifyBtn.addEventListener("click", async () => {
      const r = await act(verifyBtn, () => api.post(`/evidence/${id}/verify`));
      if (r) { toast(`Integrity: ${r.result}`, r.result !== "match"); await refresh(); await showDetail(id); }
    });
    const analyseBtn = el("a", { class: "btn small ghost", href: `#/inv/${inv.id}/analysis` }, "Analyse…");
    const transfer = el("div", { class: "row" });
    if (session.can("lead")) {
      const to = el("input", { placeholder: "New custodian", maxlength: 120 });
      const reason = el("input", { placeholder: "Reason (required)", maxlength: 2000 });
      const btn = el("button", { class: "btn small ghost" }, "Transfer custody");
      btn.addEventListener("click", async () => {
        const r = await act(btn, () => api.post(`/evidence/${id}/transfer`, { new_custodian: to.value, reason: reason.value }));
        if (r) { toast(`Custody transferred (integrity ${r.integrity_result})`, r.integrity_result !== "match"); await refresh(); await showDetail(id); }
      });
      const off = el("input", { type: "number", step: "0.001", placeholder: "Clock offset (s)" });
      const offReason = el("input", { placeholder: "How the skew was measured", maxlength: 2000 });
      const offBtn = el("button", { class: "btn small ghost" }, "Set clock offset");
      offBtn.addEventListener("click", () => act(offBtn, () => api.put(`/evidence/${id}/clock`,
        { offset_seconds: Number(off.value), reason: offReason.value }), "Clock offset recorded"));
      transfer.append(to, reason, btn, off, offReason, offBtn);
    }
    mount(detail, el("div", { class: "panel" },
      el("div", { class: "row" }, el("h2", {}, ev.original_filename), status(ev.status), el("span", { class: "spacer" }),
        session.can("analyst") ? verifyBtn : null, analyseBtn),
      el("dl", { class: "kv" },
        el("dt", {}, "Evidence ID"), el("dd", { class: "mono" }, ev.id),
        el("dt", {}, "SHA-256"), el("dd", { class: "mono" }, ev.sha256),
        el("dt", {}, "SHA-512"), el("dd", { class: "mono" }, ev.sha512),
        el("dt", {}, "Size"), el("dd", {}, `${fmtBytes(ev.size_bytes)} (${ev.size_bytes} bytes)`),
        el("dt", {}, "Source"), el("dd", {}, ev.source_description || "—"),
        el("dt", {}, "Description"), el("dd", {}, ev.description || "—"),
        el("dt", {}, "Acquired by / at"), el("dd", {}, `${ev.acquired_by} · ${fmtTime(ev.acquired_at)}`),
        el("dt", {}, "Last verified"), el("dd", {}, fmtTime(ev.last_verified_at)),
        el("dt", {}, "Stored copy"), el("dd", { class: "mono" }, `${ev.stored_relpath} (read-only)`)),
      transfer,
      el("h3", {}, "Chain of custody"),
      table([
        { label: "#", key: "sequence" }, { label: "Time (UTC)", render: (r) => fmtTime(r.timestamp) },
        { label: "Action", render: (r) => el("code", {}, r.action) }, { label: "By", key: "performed_by" },
        { label: "From → To", render: (r) => `${r.previous_custodian || "—"} → ${r.current_custodian}` },
        { label: "Integrity", render: (r) => status(r.integrity_result) },
        { label: "Description", key: "description" },
      ], ev.custody)));
  }

  // upload form
  const file = el("input", { type: "file", name: "file", required: true });
  const type = select(TYPES, "file");
  const source = el("input", { maxlength: 2000, placeholder: "e.g. web01:/var/log/auth.log" });
  const desc = el("input", { maxlength: 10000 });
  const acquired = el("input", { placeholder: "2026-11-27T10:00:00+05:30 (optional, with offset)" });
  const up = el("button", { class: "btn", type: "submit" }, "Upload & hash");
  const form = el("form", { class: "panel grid" }, el("h2", {}, "Acquire evidence"),
    el("p", { class: "muted small" }, "The file is streamed to the server, hashed (SHA-256 + SHA-512), copied to the read-only evidence store and its chain of custody opened. The original upload is discarded after a verified copy exists."),
    el("div", { class: "row" }, field("File", file), field("Evidence type", type), field("Source", source)),
    el("div", { class: "row" }, field("Description", desc), field("Acquisition time", acquired)), up);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = file.files[0];
    if (!f) return toast("Choose a file", true);
    const r = await act(up, () => api.upload(`/investigations/${inv.id}/evidence/upload`, f,
      { filename: f.name, evidence_type: type.value, source_description: source.value, description: desc.value,
        acquired_at: acquired.value.trim() }));
    if (r) {
      toast(`Acquired ${r.original_filename} · SHA-256 ${r.sha256.slice(0, 16)}…`);
      (r.warnings || []).forEach((w) => toast(w, true));
      form.reset();
      await refresh();
      await showDetail(r.id);
    }
  });
  const manifestBtn = el("button", { class: "btn ghost small" }, "Generate evidence manifest");
  manifestBtn.addEventListener("click", () => act(manifestBtn, () => api.post(`/investigations/${inv.id}/manifest`),
    (r) => `Manifest written: ${r.file} (see Reports tab)`));

  mount(root, session.can("analyst") ? form : el("p", { class: "muted" }, "Viewers cannot acquire evidence."),
    el("div", { class: "panel" }, el("div", { class: "row" }, el("h2", {}, "Evidence inventory"), el("span", { class: "spacer" }),
      session.can("analyst") ? manifestBtn : null), listBox),
    detail);
  await refresh();
  if (!listBox.querySelector("tr")) mount(detail, empty("Select an evidence item to see its details and chain of custody."));
}
