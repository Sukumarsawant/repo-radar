<p align="center"><img src="docs/logo.svg" width="128" alt="Repo Radar logo"></p>

<h1 align="center">Repo Radar</h1>

<p align="center"><em>Supply-chain risk for GitHub repos, scored and explained.</em></p>

<p align="center"><a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a></p>

Give it a public GitHub repository. Repo Radar works out what the project depends on, checks
every dependency against the OSV vulnerability database and for signs of abandonment, scores
the risk with documented weights, and writes a short report with a three-step fix plan, in
English or Marathi. Every fact in the report cites the tool call it came from.

![Dashboard](docs/screenshots/dashboard.png)

## Quickstart

```bash
git clone <this repo> && cd repo-radar
docker compose up --build
```

Open http://localhost:8000, paste a repository URL such as `https://github.com/snyk-labs/nodejs-goof`,
and press Scan. The three offline examples under the box scan bundled projects in `examples/`
and need no GitHub access.

Optional: copy `.env.example` to `.env` and set `GITHUB_TOKEN`. Without it the GitHub API allows
60 requests an hour; with it Repo Radar reads manifests two folders deep and gets commit,
archive and contributor signals for every dependency's source repository.

Without Docker:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m reporadar scan https://github.com/snyk-labs/nodejs-goof            # English report
python -m reporadar scan https://github.com/snyk-labs/nodejs-goof --lang mr  # Marathi report
python -m reporadar scan ./examples/mixed-stack --json                        # full result
pytest                                                                        # Python tests
(cd frontend && npm ci && npm test && npm run build)                          # dashboard tests and build
uvicorn reporadar.api:app --port 8000                                         # API plus dashboard
```

## How it works

```mermaid
flowchart LR
    U[Repo URL] --> A[Agent: fixed plan]
    A --> T1[fetch_manifest<br/>GitHub API, raw fallback]
    T1 --> T2[parse_manifests<br/>requirements.txt, package.json + locks,<br/>go.mod, Cargo.toml + Cargo.lock, pom.xml]
    T2 --> T3[resolve_package<br/>PyPI, npm, Go proxy, crates.io, Maven]
    T3 --> T4[osv_query<br/>one batch, exact version match]
    T3 --> T5[github_meta + scorecard<br/>registry_release fallback]
    T4 --> S[Scoring<br/>named weights]
    T5 --> S
    S --> R[Report en / mr<br/>top 5 risks + 3-step plan]
    R --> V[Trace check<br/>every fact vs cited tool result]
    T2 --> B[CycloneDX SBOM]
    A -.every call.-> L[(SQLite<br/>tool log, scans, cache)]
    V --> D[Dashboard / CLI]
    D -->|propose, then explicit approval| P[open_pr]
```

- **Tools.** `fetch_manifest`, `parse_manifests`, `resolve_package`, `osv_query`, `github_meta`,
  `scorecard`, `registry_release` and `open_pr`. Each call gets an evidence id (E1, E2, ...), and its
  arguments and result are stored in SQLite after secrets are redacted.
- **Read-only by default.** The only write is a pull request that bumps one pinned dependency.
  `propose-pr` writes a proposal and changes nothing; `approve-pr` needs an approver's name, an
  explicit approval and a `GITHUB_TOKEN`. Each proposal can be used once.
- **Rate limits.** Every host has its own limit (crates.io: one request a second, as it asks).
  `Retry-After` and GitHub's rate-limit headers are honoured, and responses are cached for a day.
- **Memory.** Scans are stored per repository. A second scan of the same repository shows what
  changed: added and removed dependencies, version changes, and new or resolved advisories.
- **No invented facts.** The report is built from templates filled only with values from tool
  results; no language model writes it. `reporadar/trace.py` checks every fact claim against the
  tool calls it cites, and the dashboard shows the result. A version or advisory id that is not in
  a cited result fails the check (see `tests/test_agent.py`).
- **Vulnerability data.** `OSV_MODE=api` queries api.osv.dev with `/v1/querybatch`. `OSV_MODE=mirror`
  uses OSV's official bulk export, indexed in SQLite (`python -m reporadar.osv_mirror`); both
  return only advisories whose affected ranges include the exact resolved version.
- **When GitHub is unreachable.** Manifests come from raw.githubusercontent.com (root folder
  only), and repository maintenance comes from the registry entry of the package the repository
  publishes, trusted only if it points back to the same repository. The report says when this
  happened.

## Scoring weights

Package score, 0 to 100 (higher is riskier), the sum of:

| Signal | Weight |
|---|---|
| Highest CVSS among matching advisories | 45 × CVSS / 10 |
| Each further advisory | +3, at most +15 |
| Listed as a malicious package (OSV MAL-) | 100 |
| Source repository archived | 20 |
| No commit for over 2 years / 1 to 2 years | 15 / 8 |
| Fewer than 3 contributors | 5 |
| OpenSSF Scorecard | 1.5 × (10 − score) |
| Marked unmaintained by an advisory database (RustSec notice) | 15 |
| Version range with no lockfile | 4 |
| Version could not be resolved | 6 |
| Dev or test-only dependency | × 0.5 (not for malicious packages) |

Repository score = 0.6 × highest package score + 0.4 × mean of the top five, plus 25 if the
repository is archived, 15 if it has no commit for over 2 years (without GitHub access: no release
for over 2 years), and 25 if the package it
publishes is deprecated, capped at 100. The verdict is **abandoned** if it is archived,
deprecated or has no commit for over 2 years; otherwise **vulnerable** if any dependency matches
an advisory; otherwise **clean**. The weights live in `reporadar/scoring.py` and are returned with
every scan.

## Evaluation

25 hand-labelled repositories: 10 intentionally vulnerable apps, 10 maintained projects and
5 archived ones (`eval/labels.json`). `python eval/run_eval.py` scans them all, runs a naive
baseline on the same manifests and writes `eval/results/`. The naive version reads top-level
manifests only, ignores versions, and flags a package if any advisory names it.

| Metric | Naive baseline | Repo Radar |
|---|---|---|
| Precision (vulnerable vs clean) | 52.9% | 70.0% |
| Recall (vulnerable) | 90.0% | 70.0% |
| False-positive rate (clean repos flagged) | 80.0% | 30.0% |
| Vulnerability claims correct for the stated version | 27.4% | 100.0% |
| Fact claims traceable to a cited tool result | not measured | 100.0% |
| Abandoned recall (all 5 archived repos) | 0.0% | 40.0% |
| Archived repos with any maintenance data | 0 | 2 |
| Non-archived repos wrongly called abandoned | 0 | 0 |

These numbers are from the committed run, made where the GitHub API was unreachable, so
Repo Radar used its raw-file and registry fallbacks. Every miss is explained in
[eval/README.md](eval/README.md), along with three fixes made after looking at an earlier run
on the same set.

## Screenshots

| | |
|---|---|
| ![Graph](docs/screenshots/graph.png) | ![Marathi report](docs/screenshots/report-marathi.png) |
| ![Evidence](docs/screenshots/report-evidence.png) | ![Packages](docs/screenshots/packages.png) |
| ![Tool log](docs/screenshots/tool-log.png) | ![Offline example](docs/screenshots/example-flask-shop.png) |

## Repository layout

```
reporadar/            agent, tools, scoring, report, trace check, API, CLI
reporadar/tools/      fetch_manifest, registry, osv_query, github_meta, scorecard, registry_release, open_pr
frontend/             React dashboard (Vite)
eval/                 labels, baseline, harness, results
examples/             offline sample projects for the dashboard
tests/                pytest suite with fixture OSV records
docs/                 screenshots, demo script, deployment notes
```

See [NOTES.md](NOTES.md) for the next round, [docs/DEMO.md](docs/DEMO.md) for the demo script
and [docs/DEPLOY.md](docs/DEPLOY.md) for hosting.

## Limits

- Direct dependencies only; lockfiles are used to resolve their versions, not to list
  transitive ones.
- Supported manifests: requirements*.txt, package.json (with package-lock.json or yarn.lock),
  go.mod, Cargo.toml (with Cargo.lock), pom.xml. pyproject.toml, Pipfile and Gradle are not read.
- It does not check whether vulnerable code is actually called.

## License

MIT
