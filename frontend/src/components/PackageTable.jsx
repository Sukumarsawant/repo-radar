import React, { useMemo, useState } from "react";
import { riskBand } from "../graph.js";

export default function PackageTable({ packages, selected, onSelect }) {
  const [q, setQ] = useState("");
  const [onlyRisky, setOnlyRisky] = useState(false);
  const rows = useMemo(
    () =>
      packages.filter(
        (p) => (!onlyRisky || p.score > 0) && (!q || p.dependency.name.toLowerCase().includes(q.toLowerCase()))
      ),
    [packages, q, onlyRisky]
  );
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Risk per package</h2>
        <div>
          <input className="filter" placeholder="filter" value={q} onChange={(e) => setQ(e.target.value)} />
          <label className="check">
            <input type="checkbox" checked={onlyRisky} onChange={(e) => setOnlyRisky(e.target.checked)} /> only risky
          </label>
        </div>
      </div>
      <table className="packages">
        <thead>
          <tr>
            <th>Package</th><th>Ecosystem</th><th>Version</th><th>Score</th><th>Advisories</th><th>Why</th><th>Unknown</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((p) => {
            const d = p.dependency;
            return (
              <tr
                key={`${d.manifest}:${d.ecosystem}:${d.name}`}
                className={selected === d.name ? "sel" : ""}
                onClick={() => onSelect(d.name)}
              >
                <td>
                  {d.name}
                  {d.scope !== "runtime" && <span className="scope">{d.scope}</span>}
                  <div className="muted small">{d.manifest}</div>
                </td>
                <td>{d.ecosystem}</td>
                <td>
                  {d.version ?? <span className="muted">unresolved</span>}
                  <div className="muted small">{d.resolution}{d.spec && d.spec !== d.version ? ` · ${d.spec}` : ""}</div>
                </td>
                <td>
                  <div className={`bar band-${riskBand(p.score)}`} style={{ width: `${Math.max(2, p.score)}%` }} />
                  {p.score}
                </td>
                <td>
                  {p.vulns.slice(0, 3).map((v) => (
                    <div key={v.id} className="small">
                      {v.id} <span className={`sev sev-${v.severity_label}`}>{v.severity_label}</span>
                      {v.fixed ? ` → ${v.fixed}` : ""}
                    </div>
                  ))}
                  {p.vulns.length > 3 && <div className="muted small">+{p.vulns.length - 3} more</div>}
                  {(p.notices ?? []).map((v) => (
                    <div key={v.id} className="small muted">{v.id} ({v.informational})</div>
                  ))}
                </td>
                <td className="small">
                  {Object.entries(p.components).map(([k, v]) => (
                    <div key={k}>{k} +{v}</div>
                  ))}
                </td>
                <td className="small muted">{p.unknown.join(", ")}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}
