# Next round: three improvements

1. **Check whether vulnerable code is actually reached.** Three of the six misses in the eval are
   maintained projects whose pinned Go and Rust versions really are listed in advisories. Most
   Go advisories name the affected functions, so Repo Radar will run `govulncheck`-style call-graph
   analysis for Go and import-level checks for Python and JavaScript, and rank advisories the code
   cannot reach below those it can, with the call path cited as evidence.

2. **Cover transitive dependencies and more manifest formats.** Today lockfiles only resolve the
   versions of direct dependencies. Next: list every package in package-lock.json, yarn.lock,
   Cargo.lock and go.sum (or a `syft` SBOM), mark how each is pulled in, and read pyproject.toml,
   Poetry, pnpm, Gradle and multi-module Maven builds (the java-goof miss).

3. **A larger, independent evaluation that runs in CI.** Grow the labelled set to 100 repositories
   whose labels come from GitHub's reviewed advisory database and archive flags rather than from
   project descriptions, run it with GitHub API access so maintenance signals are measured, and
   fail the build if precision, recall or traceability drop below the current numbers.
