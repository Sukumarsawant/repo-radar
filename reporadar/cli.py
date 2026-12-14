"""Command line: scan, history, propose-pr, approve-pr, mirror."""
from __future__ import annotations

import argparse
import json
import logging
import sys

from .agent import Agent
from .config import Settings


def _print_report(result: dict, lang: str) -> None:
    rep = result["report"][lang]
    for c in rep["summary"]:
        print(c["text"])
    print("\nTop risks:" if lang == "en" else "\nप्रमुख धोके:")
    for i, c in enumerate(rep["top_risks"], 1):
        print(f"  {i}. {c['text']}  [{', '.join(dict.fromkeys(c['evidence']))}]")
    print("\nFix plan:" if lang == "en" else "\nदुरुस्ती योजना:")
    for i, c in enumerate(rep["fix_plan"], 1):
        print(f"  {i}. {c['text']}")
    t = result["trace"][lang]
    print(f"\nTraceable claims: {t['traceable']}/{t['fact_claims']}")
    if result.get("diff"):
        d = result["diff"]
        print(f"Since scan {d['previous_scan_id']}: score {d['score_before']} -> {d['score_after']}, "
              f"{len(d['new_vulns'])} new advisories, {len(d['resolved_vulns'])} resolved, "
              f"{len(d['added'])} deps added, {len(d['removed'])} removed")
    if result["errors"]:
        print(f"{len(result['errors'])} tool calls failed (see the tool log); affected signals are marked unknown.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="reporadar", description="Supply-chain risk agent for GitHub repositories")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="scan a GitHub repo URL or a local directory")
    sc.add_argument("target")
    sc.add_argument("--ref")
    sc.add_argument("--lang", choices=["en", "mr"], default="en")
    sc.add_argument("--json", action="store_true", help="print the full result as JSON")
    sc.add_argument("--no-maintenance", action="store_true", help="skip registry/GitHub/Scorecard maintenance lookups")
    hi = sub.add_parser("history", help="list earlier scans of a repo")
    hi.add_argument("repo")
    pp = sub.add_parser("propose-pr", help="draft a version bump for one pinned dependency (no GitHub write)")
    pp.add_argument("scan_id", type=int)
    pp.add_argument("package")
    ap_ = sub.add_parser("approve-pr", help="open the PR for a pending proposal")
    ap_.add_argument("proposal_id", type=int)
    ap_.add_argument("--approved-by", required=True, help="name of the person approving the PR")
    ap_.add_argument("--head-repo", help="owner/repo to push the branch to (e.g. your fork)")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s %(name)s %(message)s")

    s = Settings()
    agent = Agent(s)
    if args.cmd == "scan":
        result = agent.scan(args.target, args.ref, maintenance=not args.no_maintenance)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            _print_report(result, args.lang)
        return 0
    if args.cmd == "history":
        for row in agent.store.scans_for(args.repo):
            print(row["id"], row["status"], row["started_at"])
        return 0
    if args.cmd == "propose-pr":
        from .pr import propose_from_scan
        print(json.dumps(propose_from_scan(agent, args.scan_id, args.package), indent=2))
        return 0
    if args.cmd == "approve-pr":
        from .tools.open_pr import approve_and_open_pr
        res = approve_and_open_pr(agent.store, agent.http, args.proposal_id, args.approved_by, args.head_repo)
        print(json.dumps(res, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
