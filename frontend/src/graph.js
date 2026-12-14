// Pure layout for the dependency graph: repo in the middle, one ring of manifests,
// and each manifest's packages fanned out in that manifest's sector of the outer ring.

export function riskBand(score) {
  if (score >= 60) return "critical";
  if (score >= 35) return "high";
  if (score >= 15) return "medium";
  if (score > 0) return "low";
  return "none";
}

export function layoutGraph(result, { width = 640, height = 640 } = {}) {
  const cx = width / 2;
  const cy = height / 2;
  const r1 = Math.min(width, height) * 0.18;
  const r2 = Math.min(width, height) * 0.42;
  const byManifest = new Map();
  for (const p of result?.packages ?? []) {
    const m = p.dependency.manifest;
    if (!byManifest.has(m)) byManifest.set(m, []);
    byManifest.get(m).push(p);
  }
  const manifests = [...byManifest.keys()].sort();
  const total = Math.max(1, result?.packages?.length ?? 0);
  const nodes = [{ id: "repo", kind: "repo", label: result?.repo ?? "", x: cx, y: cy, r: 18 }];
  const edges = [];
  let start = -Math.PI / 2;
  for (const m of manifests) {
    const pkgs = byManifest.get(m).slice().sort((a, b) => a.dependency.name.localeCompare(b.dependency.name));
    const span = (2 * Math.PI * pkgs.length) / total;
    const mid = start + span / 2;
    const mid_ = { id: `m:${m}`, kind: "manifest", label: m, x: cx + r1 * Math.cos(mid), y: cy + r1 * Math.sin(mid), r: 9 };
    nodes.push(mid_);
    edges.push({ from: "repo", to: mid_.id });
    pkgs.forEach((p, i) => {
      const a = start + (span * (i + 0.5)) / pkgs.length;
      const id = `p:${m}:${p.dependency.ecosystem}:${p.dependency.name}`;
      nodes.push({
        id,
        kind: "package",
        label: p.dependency.name,
        pkg: p,
        band: riskBand(p.score),
        x: cx + r2 * Math.cos(a),
        y: cy + r2 * Math.sin(a),
        r: 4 + Math.min(10, p.score / 10),
      });
      edges.push({ from: mid_.id, to: id });
    });
    start += span;
  }
  return { nodes, edges, width, height };
}
