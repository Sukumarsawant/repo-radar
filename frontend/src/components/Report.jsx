import React, { useState } from "react";

export default function Report({ report, calls, trace }) {
  const [open, setOpen] = useState(null);
  const failed = new Set((trace?.failures ?? []).map((f) => f.text));
  const Claim = ({ c, i }) => (
    <li className={failed.has(c.text) ? "untraced" : ""}>
      <span>{c.text}</span>{" "}
      {c.evidence.map((e) => (
        <button key={e} className="chip" onClick={() => setOpen(open === `${i}:${e}` ? null : `${i}:${e}`)} title="Show the tool call this claim cites">
          {e}
        </button>
      ))}
      {c.evidence.map((e) =>
        open === `${i}:${e}` && calls.find((x) => x.id === e) ? <Evidence key={`ev-${e}`} call={calls.find((x) => x.id === e)} /> : null
      )}
    </li>
  );
  return (
    <div className="report">
      {report.summary.map((c, i) => (
        <p key={i} className={i === 0 ? "lead" : ""}>{c.text}</p>
      ))}
      <h3>Top risks</h3>
      {report.top_risks.length ? (
        <ol>{report.top_risks.map((c, i) => <Claim key={i} c={c} i={`r${i}`} />)}</ol>
      ) : (
        <p className="muted">Nothing to flag.</p>
      )}
      <h3>Fix plan</h3>
      <ol>{report.fix_plan.map((c, i) => <Claim key={i} c={c} i={`f${i}`} />)}</ol>
    </div>
  );
}

function Evidence({ call }) {
  const args = JSON.stringify(call.args, null, 1);
  return (
    <div className="evidence">
      <div><b>{call.id}</b> · {call.tool} · {call.status} · {call.duration_ms} ms</div>
      <pre>{args.length > 600 ? `${args.slice(0, 600)}…` : args}</pre>
    </div>
  );
}
