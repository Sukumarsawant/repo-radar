# Evaluation

`labels.json` holds 25 public repositories labelled by hand from what each project says it is,
before Repo Radar looked at them: 10 intentionally vulnerable training apps, 10 maintained
libraries and tools, and 5 repositories archived by their owners.

```bash
python eval/run_eval.py        # writes results/results.json and results/results.md
```

`run_eval.py` scans every repository with the full pipeline, runs the naive baseline
(`baseline.py`) on the same manifests, and computes every number in the table from those
results. Nothing in `results/` is edited by hand.

## What is measured

| Metric | Definition |
|---|---|
| Precision, recall, false-positive rate | Over the 20 vulnerable and clean repos. A repo is predicted vulnerable when any dependency, at its resolved version, matches an advisory. |
| Vulnerability claims correct | Each "X has vulnerability Y" claim is re-checked against the OSV record: does Y's affected range include the stated version? |
| Traceable claims | Share of fact claims in the report whose values appear in the tool results they cite (`reporadar/trace.py`). |
| Abandoned recall | Over all 5 archived repos. A repo with no maintenance data counts as a miss. |

The baseline reads top-level manifests only, ignores lockfiles and versions, and flags a
package if any advisory names it. It has no maintenance signals.

## Reading the current results

The committed run was made on a machine where the GitHub REST API was unreachable, so
Repo Radar used its fallback: root-level manifests from raw.githubusercontent.com and
repository maintenance from the package registry. With a `GITHUB_TOKEN` it reads manifests
two directories deep and uses commit history, archived flags and contributor counts.

Every miss, and why:

- **anxolerd/dvpwa, fportantier/vulpy (labelled vulnerable, scanned clean).** Their
  maintainers have since upgraded the pinned dependencies. The apps are still vulnerable by
  design, but in their code, not their dependencies. This is label drift, not a scanner error.
- **snyk-labs/java-goof (labelled vulnerable, 0 dependencies).** A multi-module Maven project
  whose dependencies live in sub-module `pom.xml` files. The raw fallback reads the root only.
- **junegunn/fzf, gin-gonic/gin, BurntSushi/ripgrep (labelled clean, scanned vulnerable).**
  Their pinned versions really are listed in recent Go and RustSec advisories; every one of
  those claims re-checked as correct. The label describes a healthy project, not an
  advisory-free dependency set. Whether the vulnerable code is reachable is not checked yet
  (see NOTES.md).
- **palantir/tslint, facebookarchive/draft-js, atom/atom (archived, not called abandoned).**
  Without the GitHub API the archived flag is not visible. draft-js's registry entry points to
  the old `facebook/draft-js` name, which Repo Radar will not assume is the same repository;
  atom publishes no package.

## Changes made after looking at this set

To be open about it: three fixes were made after reading the misses of an earlier run on these
same 25 repos, so the set is not fully held out.

1. RustSec "informational" notices (for example "unmaintained") are no longer counted as
   vulnerabilities; they raise the package's maintenance risk instead.
2. When the GitHub API is unreachable, repository maintenance falls back to the registry entry
   of the package the repository publishes, trusted only when it points back at the same repo.
   Only an explicit deprecation makes the verdict "abandoned", because release age alone cannot
   tell a finished library from a dead one (google/uuid was the case that showed this).
3. npm's shorthand `repository` field (`owner/repo`) is now understood.
