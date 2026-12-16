---
name: cve
description: Handle the CVE tracker's findings (cve.scan, cve.plan, cve.show, cve.set): triage fix-first, one task per upgrade, fix and release, confirm with a scan, then mark records with evidence. Use for a scan's new, reopened or fixable advisories, or a CVE record to triage or close.
---

# CVE findings

For agents handling the CVE tracker's findings or records. Skip it otherwise. Its commands run with `create_job` (`cve.scan`, `cve.plan`, `cve.show`, `cve.set`); pass `by` (your handle) to `cve.set`.

1. **Triage fix-first:** known exploited, then EPSS, then severity, as a scan lists them. First check it's ours: shipped (not test data, an example or a dev tool) and reachable. If not, go to 6.
2. **One task per upgrade:** `cve.plan {project}` gives a line a package (from, to, what it fixes). Open a task for each, unless one is open.
3. **Every open advisory with a fix gets a PR at the next scan,** not only new ones: a scan's `fixable` lists those a plan line fixes with no open PR. A fix the plan can't name counts too: a release outside the registry (SheetJS's CDN), or the parent crate whose upgrade drops a vulnerable transitive one. The PR takes the version, tests, and is recorded on its advisories as soon as it's open (`cve.set pr=`, no status). Its reviewer merges it once its checks pass: nothing waits for James. `cve.report` lists every PR and what it fixes.
4. **Confirm:** `cve.scan {project}` once the fix is on the ref. "Still there" means it isn't yet.
5. **Mark with evidence:** `status=fixed` with `pr=`, `commit=` or `fixed_in=`. Never fixed on a guess. A fix OSV doesn't name: `fixed_in=<package> <version>` (the package's name too: a bare version is never read), and scans confirm it once every pinned version reaches it. An advisory OSV withdraws closes on its own at the next scan.
6. **Not affected** only once you've shown why: VEX's justification (`component_not_present` for test data) and a note. Unsure means affected, or ask.

Read `references/triage.md` before marking a record not_affected, and for a reopened one.
