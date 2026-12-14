import React, { useState } from "react";
import { api } from "../api.js";

export default function PrPanel({ result }) {
  const candidates = result.packages.filter((p) => p.dependency.pinned && p.vulns.some((v) => v.fixed));
  const [pkg, setPkg] = useState(candidates[0]?.dependency.name ?? "");
  const [proposal, setProposal] = useState(null);
  const [name, setName] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [headRepo, setHeadRepo] = useState("");
  const [msg, setMsg] = useState("");
  const local = result.repo.startsWith("local/");

  async function propose() {
    setMsg("");
    try {
      setProposal(await api.proposePr(result.scan_id, pkg));
    } catch (e) {
      setMsg(e.message);
    }
  }
  async function approve() {
    setMsg("");
    try {
      const r = await api.approvePr(proposal.proposal_id, name, headRepo);
      setMsg(`Pull request opened: ${r.url}`);
    } catch (e) {
      setMsg(e.message);
    }
  }

  return (
    <section className="panel">
      <h2>Bump one pinned dependency</h2>
      <p className="muted">
        Step 1 writes a proposal and changes nothing. Step 2 opens the pull request only after you type your name and
        confirm. It needs a GITHUB_TOKEN that can push to the repository or your fork.
      </p>
      {local && <p className="note">Pull requests can only be opened for GitHub repositories, not the offline examples.</p>}
      {candidates.length === 0 ? (
        <p>No pinned dependency with a published fix.</p>
      ) : (
        <div className="pr-step">
          <select value={pkg} onChange={(e) => setPkg(e.target.value)}>
            {candidates.map((p) => (
              <option key={p.dependency.name} value={p.dependency.name}>
                {p.dependency.name} {p.dependency.version}
              </option>
            ))}
          </select>
          <button onClick={propose} disabled={local}>Propose</button>
        </div>
      )}
      {proposal && (
        <div className="proposal">
          <div><b>{proposal.title}</b> in {proposal.manifest}</div>
          <p className="small">{proposal.body}</p>
          <input placeholder="your name (approver)" value={name} onChange={(e) => setName(e.target.value)} />
          <input placeholder="fork owner/repo (optional)" value={headRepo} onChange={(e) => setHeadRepo(e.target.value)} />
          <label className="check">
            <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} /> I approve opening this pull request
          </label>
          <button onClick={approve} disabled={!confirm || !name.trim()}>Open pull request</button>
        </div>
      )}
      {msg && <p className="note">{msg}</p>}
    </section>
  );
}
