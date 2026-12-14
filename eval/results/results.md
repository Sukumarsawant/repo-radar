Generated 2026-12-14T12:21:39+00:00 by eval/run_eval.py; OSV source: osv-mirror; repos scanned: 25 (failed: 0); manifests read via: raw.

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

| Repo | Label | Repo Radar | Baseline | Deps | Vulnerable deps | Traceable claims |
|---|---|---|---|---|---|---|
| snyk-labs/nodejs-goof | vulnerable | vulnerable | vulnerable | 35 | 20 | 6/6 |
| OWASP/NodeGoat | vulnerable | vulnerable | vulnerable | 35 | 8 | 6/6 |
| appsecco/dvna | vulnerable | vulnerable | vulnerable | 19 | 9 | 7/7 |
| cr0hn/vulnerable-node | vulnerable | vulnerable | vulnerable | 8 | 2 | 3/3 |
| adeyosemanputra/pygoat | vulnerable | vulnerable | vulnerable | 32 | 15 | 6/6 |
| anxolerd/dvpwa | vulnerable | clean | vulnerable | 20 | 0 | 0/0 |
| fportantier/vulpy | vulnerable | clean | vulnerable | 9 | 0 | 6/6 |
| snyk-labs/java-goof | vulnerable | clean | clean | 0 | 0 | 0/0 |
| CSPF-Founder/JavaVulnerableLab | vulnerable | vulnerable | vulnerable | 11 | 7 | 6/6 |
| dolevf/Damn-Vulnerable-GraphQL-Application | vulnerable | vulnerable | vulnerable | 46 | 13 | 6/6 |
| spf13/cobra | clean | clean | clean | 4 | 0 | 0/0 |
| junegunn/fzf | clean | vulnerable | vulnerable | 11 | 2 | 3/3 |
| gin-gonic/gin | clean | vulnerable | vulnerable | 32 | 2 | 3/3 |
| charmbracelet/bubbletea | clean | clean | vulnerable | 20 | 0 | 0/0 |
| BurntSushi/ripgrep | clean | vulnerable | vulnerable | 13 | 1 | 2/2 |
| sharkdp/fd | clean | clean | vulnerable | 25 | 0 | 0/0 |
| sharkdp/bat | clean | clean | vulnerable | 50 | 0 | 1/1 |
| chalk/chalk | clean | clean | vulnerable | 9 | 0 | 6/6 |
| sindresorhus/ky | clean | clean | vulnerable | 15 | 0 | 6/6 |
| google/uuid | clean | clean | clean | 0 | 0 | 1/1 |
| request/request | abandoned | vulnerable, abandoned | vulnerable | 40 | 5 | 8/8 |
| palantir/tslint | abandoned | vulnerable | vulnerable | 40 | 5 | 6/6 |
| angular/angular.js | abandoned | vulnerable, abandoned | vulnerable | 79 | 12 | 8/8 |
| facebookarchive/draft-js | abandoned | vulnerable | vulnerable | 43 | 2 | 3/3 |
| atom/atom | abandoned | vulnerable | vulnerable | 63 | 6 | 6/6 |
