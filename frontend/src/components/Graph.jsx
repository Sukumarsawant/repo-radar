import React, { useMemo } from "react";
import { layoutGraph } from "../graph.js";

export default function Graph({ result, selected, onSelect }) {
  const g = useMemo(() => layoutGraph(result, { width: 640, height: 640 }), [result]);
  const pos = useMemo(() => Object.fromEntries(g.nodes.map((n) => [n.id, n])), [g]);
  const showLabels = g.nodes.length < 60;
  return (
    <svg viewBox={`0 0 ${g.width} ${g.height}`} className="graph" role="img" aria-label="Dependency graph">
      {g.edges.map((e) => (
        <line key={`${e.from}-${e.to}`} x1={pos[e.from].x} y1={pos[e.from].y} x2={pos[e.to].x} y2={pos[e.to].y} className="edge" />
      ))}
      {g.nodes.map((n) => {
        const isSel = n.pkg && selected === n.pkg.dependency.name;
        return (
          <g
            key={n.id}
            className={`node ${n.kind} ${n.band ? `band-${n.band}` : ""} ${isSel ? "sel" : ""}`}
            onClick={() => n.pkg && onSelect(n.pkg.dependency.name)}
          >
            <circle cx={n.x} cy={n.y} r={n.r} />
            <title>
              {n.pkg
                ? `${n.label} ${n.pkg.dependency.version ?? "(unresolved)"}: score ${n.pkg.score}, ${n.pkg.vulns.length} advisories`
                : n.label}
            </title>
            {(n.kind !== "package" || showLabels || isSel || n.band === "critical") && (
              <text x={n.x} y={n.y - n.r - 3} textAnchor="middle">
                {n.kind === "repo" ? "" : n.label}
              </text>
            )}
          </g>
        );
      })}
    </svg>
  );
}
