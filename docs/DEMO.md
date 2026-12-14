# Demo script (about 2 minutes)

Before recording: `docker compose up --build`, open http://localhost:8000, and scan
`https://github.com/snyk-labs/nodejs-goof` once so the second scan shows the diff.

1. **The problem (10 s).** "Most code we ship is other people's code. Repo Radar tells you which of
   a repository's dependencies are risky, and proves every claim."
2. **Scan (20 s).** Paste `https://github.com/snyk-labs/nodejs-goof`, press Scan. Point at the cards:
   risk score, verdict, 35 dependencies, 20 with known vulnerabilities, traceable claims 6/6.
3. **Graph (15 s).** Red and orange nodes are the riskiest packages. Click mongoose; the package
   table highlights it.
4. **Report and evidence (25 s).** Read the first risk. Click its E-chip to open the tool call it
   cites: the OSV query that returned the advisory. "No claim without a tool call."
5. **Marathi (10 s).** Toggle मराठी. Same report, same evidence.
6. **Memory (10 s).** Point at "Since scan N: score X → Y": the second scan compares itself with the first.
7. **Tool log (15 s).** Open the tool log tab: every call, its arguments with secrets redacted, timing,
   and the signals that could not be fetched.
8. **Safe write (15 s).** Pull request tab: choose a pinned package, press Propose. Nothing is
   written until you type your name and tick the approval box.
9. **Measured (15 s).** Show the README eval table: 25 labelled repos, false-positive rate 30% against
   80% for a naive scanner, 100% of vulnerability claims correct for the stated version.
