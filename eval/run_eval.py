"""Score Repo Radar and the naive baseline against eval/labels.json.

    python eval/run_eval.py            # scans all 25 repos, writes eval/results/
    python eval/run_eval.py --limit 3  # quick smoke run

Metrics, all computed here from the scan results (nothing is typed in by hand):
  * vulnerable detection over the 20 vulnerable + clean repos: precision, recall,
    false-positive rate (a repo is predicted vulnerable if the verdict is 'vulnerable'
    or any package has a matching advisory)
  * abandoned recall over the 5 archived repos; only counted for repos where GitHub
    metadata was actually fetched, otherwise reported as not measured
  * traceability: share of fact claims in the report whose values appear in the
    tool results they cite (reporadar.trace)
  * claim correctness: share of vulnerability claims where the cited advisory's
    affected ranges really include the stated version, re-checked from the OSV record
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reporadar.agent import Agent  # noqa: E402
from reporadar.config import Settings  # noqa: E402
from reporadar.osv_mirror import Mirror  # noqa: E402
from reporadar.versions import osv_affected  # noqa: E402

sys.path.insert(0, str(ROOT / "eval"))
from baseline import naive_scan  # noqa: E402

OUT = ROOT / "eval" / "results"


def advisory_applies(mirror: Mirror, ecosystem: str, name: str, version: str, vid: str) -> bool:
    if not version:
        return False
    for rec in mirror.records_for(ecosystem, name):
        if rec["id"] != vid:
            continue
        for aff in rec.get("affected", []):
            pkg = aff.get("package", {})
            if pkg.get("ecosystem") == ecosystem and (pkg.get("name", "").lower() == name.lower()
                                                       or ecosystem == "PyPI"):
                try:
                    if osv_affected(ecosystem, version, aff):
                        return True
                except Exception:
                    return False
    return False


def rates(rows: list[dict], key: str) -> dict:
    pos = [r for r in rows if r["label"] == "vulnerable"]
    neg = [r for r in rows if r["label"] == "clean"]
    tp = sum(1 for r in pos if r[key] == "vulnerable")
    fp = sum(1 for r in neg if r[key] == "vulnerable")
    fn = len(pos) - tp
    tn = len(neg) - fp
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / len(pos), 3) if pos else None,
            "fpr": round(fp / len(neg), 3) if neg else None}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()
    labels = json.loads((ROOT / "eval" / "labels.json").read_text())["repos"]
    if args.limit:
        labels = labels[: args.limit]
    s = Settings()
    if s.osv_mode != "mirror":
        print("note: OSV_MODE=api; claim correctness is re-checked against the local mirror, so build it first",
              file=sys.stderr)
    mirror = Mirror(s.osv_mirror_path)
    agent = Agent(s, mirror=mirror if s.osv_mode == "mirror" else None)
    rows = []
    for item in labels:
        repo, label = item["repo"], item["label"]
        t0 = time.time()
        row = {"repo": repo, "label": label}
        try:
            r = agent.scan(f"https://github.com/{repo}")
        except Exception as e:
            row.update({"error": f"{type(e).__name__}: {e}", "pred": None, "baseline_pred": None})
            rows.append(row)
            print(f"{repo:48} ERROR {e}")
            continue
        fetch = next(c for c in r["tool_calls"] if c["tool"] == "fetch_manifest")
        files = fetch["result"]["files"]
        base = naive_scan(files, mirror)
        vuln_claims = [c for c in r["report"]["en"]["top_risks"] if "vuln_id" in c.get("facts", {})]
        correct = sum(1 for c in vuln_claims if advisory_applies(
            mirror, c["facts"].get("ecosystem", ""), c["facts"]["package"], c["facts"].get("version", ""),
            c["facts"]["vuln_id"]))
        b_correct = sum(1 for c in base["claims"] if advisory_applies(
            mirror, c["ecosystem"], c["package"], c["version"], c["advisory"]))
        any_vuln = any(p["vulns"] for p in r["packages"])
        row.update({
            "pred": "abandoned" if r["repo_score"]["abandoned"] else ("vulnerable" if any_vuln else "clean"),
            "vuln_pred": "vulnerable" if any_vuln else "clean",
            "abandoned_pred": r["repo_score"]["abandoned"],
            "maintenance_measured": r["signals"]["repo_maintenance"],
            "fetched_via": r.get("fetched_via"),
            "score": r["repo_score"]["score"],
            "dependencies": len(r["packages"]),
            "vulnerable_packages": sum(1 for p in r["packages"] if p["vulns"]),
            "trace_traceable": r["trace"]["en"]["traceable"], "trace_total": r["trace"]["en"]["fact_claims"],
            "vuln_claims": len(vuln_claims), "vuln_claims_correct": correct,
            "baseline_pred": base["verdict"], "baseline_dependencies": base["dependencies"],
            "baseline_flagged": base["flagged"], "baseline_claims": len(base["claims"]),
            "baseline_claims_correct": b_correct,
            "seconds": round(time.time() - t0, 1), "scan_id": r["scan_id"],
        })
        rows.append(row)
        print(f"{repo:48} {label:10} pred={row['vuln_pred']:10} base={row['baseline_pred']:10} "
              f"deps={row['dependencies']:3} trace={row['trace_traceable']}/{row['trace_total']}")

    ok = [r for r in rows if r.get("pred") is not None]
    full = rates([dict(r, p=r["vuln_pred"]) for r in ok], "p")
    naive = rates([dict(r, p=r["baseline_pred"]) for r in ok], "p")
    ab = [r for r in ok if r["label"] == "abandoned"]
    ab_measured = [r for r in ab if r["maintenance_measured"]]
    tr_n = sum(r["trace_total"] for r in ok)
    tr_ok = sum(r["trace_traceable"] for r in ok)
    vc = sum(r["vuln_claims"] for r in ok)
    vc_ok = sum(r["vuln_claims_correct"] for r in ok)
    bc = sum(r["baseline_claims"] for r in ok)
    bc_ok = sum(r["baseline_claims_correct"] for r in ok)
    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "osv_backend": "osv-mirror" if agent.mirror else "api.osv.dev",
        "repos_scanned": len(ok), "repos_failed": len(rows) - len(ok),
        "fetched_via": sorted({r["fetched_via"] for r in ok if r.get("fetched_via")}),
        "full": {**full, "traceability": round(tr_ok / tr_n, 3) if tr_n else None,
                 "claim_correctness": round(vc_ok / vc, 3) if vc else None,
                 # every archived repo counts; one without maintenance data is a miss, not excluded
                 "abandoned_recall": round(sum(r["abandoned_pred"] for r in ab) / len(ab), 3) if ab else None,
                 "abandoned_measured": len(ab_measured),
                 "abandoned_false_alarms": sum(1 for r in ok if r["label"] != "abandoned" and r["abandoned_pred"])},
        "baseline": {**naive, "traceability": None,
                     "claim_correctness": round(bc_ok / bc, 3) if bc else None,
                     "abandoned_recall": 0.0 if ab else None, "abandoned_measured": 0,
                     "abandoned_false_alarms": 0},
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results.json").write_text(json.dumps({"summary": summary, "rows": rows}, indent=2))
    (OUT / "results.md").write_text(render(summary, rows))
    print(render(summary, rows))
    return 0


def fmt(v, pct=True):
    if v is None:
        return "not measured"
    return f"{v * 100:.1f}%" if pct else str(v)


def render(s: dict, rows: list[dict]) -> str:
    f, b = s["full"], s["baseline"]
    lines = [
        f"Generated {s['generated_at']} by eval/run_eval.py; OSV source: {s['osv_backend']}; "
        f"repos scanned: {s['repos_scanned']} (failed: {s['repos_failed']}); manifests read via: {', '.join(s['fetched_via'])}.",
        "",
        "| Metric | Naive baseline | Repo Radar |",
        "|---|---|---|",
        f"| Precision (vulnerable vs clean) | {fmt(b['precision'])} | {fmt(f['precision'])} |",
        f"| Recall (vulnerable) | {fmt(b['recall'])} | {fmt(f['recall'])} |",
        f"| False-positive rate (clean repos flagged) | {fmt(b['fpr'])} | {fmt(f['fpr'])} |",
        f"| Vulnerability claims correct for the stated version | {fmt(b['claim_correctness'])} | {fmt(f['claim_correctness'])} |",
        f"| Fact claims traceable to a cited tool result | {fmt(b['traceability'])} | {fmt(f['traceability'])} |",
        f"| Abandoned recall (all {len([r for r in rows if r['label'] == 'abandoned'])} archived repos) | {fmt(b['abandoned_recall'])} | {fmt(f['abandoned_recall'])} |",
        f"| Archived repos with any maintenance data | {b['abandoned_measured']} | {f['abandoned_measured']} |",
        f"| Non-archived repos wrongly called abandoned | {b['abandoned_false_alarms']} | {f['abandoned_false_alarms']} |",
        "",
        "| Repo | Label | Repo Radar | Baseline | Deps | Vulnerable deps | Traceable claims |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        if r.get("pred") is None:
            lines.append(f"| {r['repo']} | {r['label']} | error | error | | | |")
            continue
        pred = r["vuln_pred"] + (", abandoned" if r["abandoned_pred"] else "")
        lines.append(f"| {r['repo']} | {r['label']} | {pred} | {r['baseline_pred']} | {r['dependencies']} | "
                     f"{r['vulnerable_packages']} | {r['trace_traceable']}/{r['trace_total']} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    raise SystemExit(main())
