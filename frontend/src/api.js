async function req(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  return data;
}

export const api = {
  health: () => req("GET", "/api/health"),
  examples: () => req("GET", "/api/examples"),
  startScan: (target) => req("POST", "/api/scan", { target }),
  scan: (id) => req("GET", `/api/scans/${id}`),
  history: (repo) => req("GET", `/api/repos/${repo}/scans`),
  proposePr: (scanId, pkg) => req("POST", `/api/scans/${scanId}/propose-pr`, { package: pkg }),
  approvePr: (proposalId, approvedBy, headRepo) =>
    req("POST", `/api/proposals/${proposalId}/approve`, {
      approve: true,
      approved_by: approvedBy,
      head_repo: headRepo || null,
    }),
};

export async function pollScan(id, onUpdate, { interval = 1000, signal } = {}) {
  for (;;) {
    if (signal?.aborted) return null;
    const s = await api.scan(id);
    onUpdate?.(s);
    if (s.status !== "running") return s;
    await new Promise((r) => setTimeout(r, interval));
  }
}
