import React, { useState } from "react";

export default function ToolLog({ calls, errors }) {
  const [open, setOpen] = useState(null);
  return (
    <section className="panel">
      <h2>Tool log</h2>
      <p className="muted">Every tool call, in order, with redacted arguments. Report claims cite these ids.</p>
      <table className="log">
        <thead><tr><th>Id</th><th>Tool</th><th>Status</th><th>ms</th><th>Arguments</th></tr></thead>
        <tbody>
          {calls.map((c) => (
            <React.Fragment key={c.id}>
              <tr onClick={() => setOpen(open === c.id ? null : c.id)} className={c.status !== "ok" ? "err" : ""}>
                <td>{c.id}</td>
                <td>{c.tool}</td>
                <td>{c.status}</td>
                <td>{c.duration_ms}</td>
                <td className="mono small">{summarize(c.args)}</td>
              </tr>
              {open === c.id && (
                <tr><td colSpan={5}><pre>{JSON.stringify(c.status === "ok" ? c.result : c.error, null, 1).slice(0, 4000)}</pre></td></tr>
              )}
            </React.Fragment>
          ))}
        </tbody>
      </table>
      {errors?.length > 0 && (
        <>
          <h3>Signals that could not be fetched</h3>
          <ul className="small">{errors.slice(0, 30).map((e, i) => <li key={i}>{e}</li>)}</ul>
        </>
      )}
    </section>
  );
}

function summarize(args) {
  const s = JSON.stringify(args);
  return s.length > 140 ? `${s.slice(0, 140)}…` : s;
}
