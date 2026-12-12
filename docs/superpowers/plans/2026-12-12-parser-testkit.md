# Parser Testkit Implementation Plan

> **For agentic workers:** Use the assigned bounded task ownership; preserve concurrent edits.

**Goal:** Ship one tested reporting/contract implementation to all six OSS parsers.
**Architecture:** Python standard library toolkit with two immutable-pinned composite actions; per-language evidence manifests and existing semantic tests remain in parser repositories.
**Tech Stack:** Python 3, GitHub Actions, Go native fuzz artifacts.
**Spec:** ../specs/2026-12-12-parser-testkit-design.md

## Global Constraints

Preserve existing parser APIs, checks, pins and budgets. No new oracle family without an uncovered contract. 4096 files/32 MiB cache cap. Failures always retain their failing status. No admin bypass or auto-merge.

## Review Focus

- Missing/changed source anchors fail manifest verification.
- Symlinks and traversal never leak files outside the checkout/cache.
- Timeout/build failures without input remain failures, with raw logs.
- Repeated input bytes yield stable target-scoped fingerprints across runs.
- Required protected checks include manifest validation and existing checks remain intact.

## Tasks

- [ ] Toolkit worker: implement `scripts/verify_contract.py` and `scripts/fuzz_report.py`, composite `contracts/action.yml` and `fuzz-report/action.yml`, tests, README, MIT license and readonly CI. Contract schema is schema_version/language/evidence_files/capabilities/fuzz_targets. Collector CLI is `collect --target --corpus --artifact --log --exit-code [value] --root [checkout]`; `summarize REPORT...` deduplicates. No remote publication before parent review.
- [ ] Contract worker: port existing `.Codex/parser-capabilities.json` rows into each fresh worktree `.github/parser-contract.json`, removing local snapshot/worktree fields, preserving bounded claims/limitations, refreshing source hashes, adding actual fuzz target names. Add concise `AGENTS.md` engineering rules. Own only those two files per parser.
- [ ] Parent: integrate contract action into one existing protected Go job per parser; replace inline collectors with common pinned action and log/exit capture; update FUZZING docs. Review toolkit and manifests once. Publish tested toolkit, resolve immutable action SHA, verify all manifests/actionlint locally. Submit six PRs and manually merge only all intended jobs succeed. Run hosted fuzz smoke, check reports and refresh local evidence index only for changed anchors.
- [ ] Completion: confirm all seven repositories published/merged, six reports usable, source evidence verifier passes, and record any actual unresolved failures. Stop this round.


## Schema 2 inventory follow-up

Require an exact `go_modules` inventory, including root and hidden nested modules, with normalized relative paths and existing contained-path checks. Discover regular `go.mod` files via `os.walk` without following symlink directories; exclude only `.git` and `vendor` directories and reject encountered symlink module files. Test missing/stale/duplicate/malformed/traversal/symlink declarations, nested and hidden module additions, ignored trees, and no outputs on failure. Preserve anchor and fuzz validation. Upgrade consumer manifests with immutable pins after toolkit review and CI. This requires explicit module review, not proof of CI execution; no workflow inference, Go execution, or dependency parser is added.


## Counterexample scope follow-up

Keep collected report schema 1 and target+NUL+bytes fingerprints unchanged. Summary output schema 2 groups verified inputs within explicit stripped/casefolded repository scopes across revisions/runs; unknown ownership isolates each distinct resolved report with a first-seen 1-based report index. Preserve original occurrence metadata and all artifact/outcome validation; reject repository metadata other than string/null. Synthetic same-target/bytes fixtures cover cross-repository separation, reruns/aliases, unknown/repeated reports, target isolation, malformed metadata and tamper controls. This corrects a generic summary grouping contract; it does not demonstrate a query-triggered parser failure or a collision among current language-prefixed hosted targets. No collector, action, contract, dependency or consumer pin changes.
