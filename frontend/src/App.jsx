import React, { useEffect, useMemo, useRef, useState } from "react";
import { api, pollScan } from "./api.js";
import Graph from "./components/Graph.jsx";
import Report from "./components/Report.jsx";
import PackageTable from "./components/PackageTable.jsx";
import ToolLog from "./components/ToolLog.jsx";
import PrPanel from "./components/PrPanel.jsx";
import { riskBand } from "./graph.js";

export default function App() {
  const [target, setTarget] = useState("");
  const [examples, setExamples] = useState([]);
  const [health, setHealth] = useState(null);
  const [scan, setScan] = useState(null);
  const [error, setError] = useState("");
  const [lang, setLang] = useState("en");
  const [selected, setSelected] = useState(null);
  const [tab, setTab] = useState("packages");
  const abort = useRef(null);

  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth(null));
    api.examples().then(setExamples).catch(() => setExamples([]));
    const id = new URLSearchParams(location.search).get("scan");
    if (id) load(Number(id));
  }, []);

  async function load(id) {
    abort.current?.abort();
    const ctl = new AbortController();
    abort.current = ctl;
    setError("");
    try {
      const s = await pollScan(id, setScan, { signal: ctl.signal });
      if (s?.status === "error") setError(s.result?.error || "scan failed");
    } catch (e) {
      setError(String(e.message || e));
    }
  }

  async function start(t) {
    const value = (t ?? target).trim();
    if (!value) return;
    setSelected(null);
    setScan(null);
    setError("");
    try {
      const { scan_id } = await api.startScan(value);
      history.replaceState(null, "", `?scan=${scan_id}`);
      await load(scan_id);
    } catch (e) {
      setError(String(e.message || e));
    }
  }

  const r = scan?.status === "done" ? scan.result : null;
  const vulnCount = useMemo(() => (r ? r.packages.filter((p) => p.vulns.length).length : 0), [r]);

  return (
    <div className="app">
      <header>
        <div className="brand">
          <span className="logo" aria-hidden>◎</span> Repo Radar
          <span className="tag">supply-chain risk for a GitHub repository</span>
        </div>
        <div className="health">
          {health ? (
            <>OSV: {health.osv_backend} · GitHub token: {health.github_token ? "set" : "not set"}</>
          ) : (
            "API not reachable"
          )}
        </div>
      </header>

      <form
        className="scanbar"
        onSubmit={(e) => {
          e.preventDefault();
          start();
        }}
      >
        <input
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder="https://github.com/owner/repo"
          aria-label="GitHub repository URL"
        />
        <button type="submit" disabled={scan?.status === "running"}>
          {scan?.status === "running" ? "Scanning…" : "Scan"}
        </button>
        {examples.length > 0 && (
          <div className="examples">
            Offline examples:
            {examples.map((x) => (
              <button type="button" key={x} className="link" onClick={() => start(`example:${x}`)}>
                {x}
              </button>
            ))}
          </div>
        )}
      </form>

      {error && <div className="error">{error}</div>}
      {scan?.status === "running" && <div className="running">Scanning {scan.repo}… every tool call is being logged.</div>}

      {r && (
        <>
          <section className="cards">
            <Card label="Risk score" value={`${r.repo_score.score}/100`} band={riskBand(r.repo_score.score)} />
            <Card label="Verdict" value={r.repo_score.verdict} band={r.repo_score.verdict === "clean" ? "none" : "high"} />
            <Card label="Dependencies" value={r.packages.length} />
            <Card label="With known vulnerabilities" value={vulnCount} band={vulnCount ? "high" : "none"} />
            <Card label="Traceable claims" value={`${r.trace[lang].traceable}/${r.trace[lang].fact_claims}`} />
            <Card label="Tool calls" value={r.tool_calls.length} />
          </section>
          {r.fetch_notes && <div className="note">{r.fetch_notes}.</div>}
          {r.diff && <Diff diff={r.diff} />}

          <div className="grid">
            <section className="panel">
              <h2>Dependency graph</h2>
              <Graph result={r} selected={selected} onSelect={setSelected} />
              <Legend />
            </section>
            <section className="panel">
              <div className="panel-head">
                <h2>Report</h2>
                <div className="toggle" role="group" aria-label="Report language">
                  <button className={lang === "en" ? "on" : ""} onClick={() => setLang("en")}>English</button>
                  <button className={lang === "mr" ? "on" : ""} onClick={() => setLang("mr")}>मराठी</button>
                </div>
              </div>
              <Report report={r.report[lang]} calls={r.tool_calls} trace={r.trace[lang]} />
            </section>
          </div>

          <nav className="tabs">
            {["packages", "tool log", "pull request", "weights"].map((t) => (
              <button key={t} className={tab === t ? "on" : ""} onClick={() => setTab(t)}>
                {t}
              </button>
            ))}
          </nav>
          {tab === "packages" && <PackageTable packages={r.packages} selected={selected} onSelect={setSelected} />}
          {tab === "tool log" && <ToolLog calls={r.tool_calls} errors={r.errors} />}
          {tab === "pull request" && <PrPanel result={r} />}
          {tab === "weights" && <Weights weights={r.weights} />}
        </>
      )}
      <footer>Read-only by default. Pull requests are opened only after an explicit approval.</footer>
    </div>
  );
}

function Card({ label, value, band }) {
  return (
    <div className={`card ${band ? `band-${band}` : ""}`}>
      <div className="card-label">{label}</div>
      <div className="card-value">{value}</div>
    </div>
  );
}

function Legend() {
  return (
    <div className="legend">
      {["critical", "high", "medium", "low", "none"].map((b) => (
        <span key={b}>
          <i className={`dot band-${b}`} /> {b}
        </span>
      ))}
    </div>
  );
}

function Diff({ diff }) {
  const parts = [];
  if (diff.added.length) parts.push(`${diff.added.length} added`);
  if (diff.removed.length) parts.push(`${diff.removed.length} removed`);
  if (diff.version_changes.length) parts.push(`${diff.version_changes.length} version changes`);
  if (diff.new_vulns.length) parts.push(`${diff.new_vulns.length} new advisories`);
  if (diff.resolved_vulns.length) parts.push(`${diff.resolved_vulns.length} advisories resolved`);
  return (
    <div className="note">
      Since scan {diff.previous_scan_id}: score {diff.score_before} → {diff.score_after}
      {parts.length ? `; ${parts.join(", ")}` : "; no dependency changes"}.
    </div>
  );
}

function Weights({ weights }) {
  return (
    <section className="panel">
      <h2>Scoring weights</h2>
      <table>
        <tbody>
          {Object.entries(weights?.package ?? {}).map(([k, v]) => (
            <tr key={k}><td>{k}</td><td>{v}</td></tr>
          ))}
          {Object.entries(weights?.repo ?? {}).map(([k, v]) => (
            <tr key={`r-${k}`}><td>repo.{k}</td><td>{v}</td></tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
