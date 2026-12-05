// Thin client for the DFIRWorkbench REST API. The session token lives in sessionStorage
// (cleared when the tab closes); every request sends it as a Bearer header.

const KEY = "dfirwb.session";

export const session = {
  get() { try { return JSON.parse(sessionStorage.getItem(KEY)); } catch { return null; } },
  set(data) { sessionStorage.setItem(KEY, JSON.stringify(data)); },
  clear() { sessionStorage.removeItem(KEY); },
  role() { return this.get()?.user?.role || null; },
  can(min) {
    const order = ["viewer", "analyst", "lead", "admin"];
    const r = this.role();
    return r !== null && order.indexOf(r) >= order.indexOf(min);
  },
};

export class ApiError extends Error {
  constructor(status, detail) {
    super(typeof detail === "string" ? detail : formatDetail(detail));
    this.status = status;
  }
}

function formatDetail(detail) {
  if (Array.isArray(detail)) return detail.map((d) => `${(d.loc || []).slice(1).join(".")}: ${d.msg}`).join("; ");
  return JSON.stringify(detail);
}

function qs(params) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v === undefined || v === null || v === "" || v === false) continue;
    if (Array.isArray(v)) v.forEach((x) => p.append(k, x));
    else p.append(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export async function request(method, path, { json, body, params, contentType, raw } = {}) {
  const headers = {};
  const s = session.get();
  if (s?.token) headers.Authorization = `Bearer ${s.token}`;
  let payload;
  if (json !== undefined) { headers["Content-Type"] = "application/json"; payload = JSON.stringify(json); }
  else if (body !== undefined) { headers["Content-Type"] = contentType || "application/octet-stream"; payload = body; }
  const res = await fetch(`/api${path}${qs(params)}`, { method, headers, body: payload });
  if (res.status === 401 && path !== "/auth/login") {
    session.clear();
    window.dispatchEvent(new CustomEvent("dfir:unauthorized"));
  }
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail ?? detail; } catch { /* non-JSON error */ }
    throw new ApiError(res.status, detail);
  }
  if (raw) return res;
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.text();
}

export const api = {
  get: (p, params) => request("GET", p, { params }),
  post: (p, json, params) => request("POST", p, { json: json ?? {}, params }),
  patch: (p, json) => request("PATCH", p, { json }),
  put: (p, json) => request("PUT", p, { json }),
  del: (p, params) => request("DELETE", p, { params }),
  upload: (p, file, params, contentType) => request("POST", p, { body: file, params, contentType }),
  blob: async (p, params) => (await request("GET", p, { params, raw: true })).blob(),
};
