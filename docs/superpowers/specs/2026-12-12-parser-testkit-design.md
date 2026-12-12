# Parser testkit design

Implement the structural direction accepted by “fix it all”: carry authoritative semantic outcomes through parser passes, distinguish test evidence claims, and replace repeated model-led discovery with bounded automated failure reports.

## Approach

Keep language-specific parser implementations and independent oracles in each parser repository. Use one small public CraftedSignal/parser-testkit repository for Python-standard-library contract verification and fuzz artifact collection, consumed through immutable-SHA-pinned composite actions. This avoids six diverging copies and preserves independent parser release schedules. A cross-language semantic evaluator would conflate dialects; extending six inline collectors would duplicate maintenance.

## Deliverables

Each parser declares six existing bounded capability contracts in `.github/parser-contract.json`, with hashed source anchors, evidence kinds, limitations and the actual fuzz target inventory. Ordinary protected Go checks validate the manifest before their existing suite. This verifies evidence anchors, not semantic truth or vendor execution.

The shared collector preserves the bounded mutation cache, seed/failure corpus and raw fuzz log. `report.json` records actual toolchain, revision/run URL, exit status, target and native Go reproducer paths. Counterexample fingerprints depend on target and input bytes and identify raw input, not a shared failure across repositories. Failures without a verified reproducer remain explicit unclassified failures. No classifier converts a failing run to success. The schema 2 summary accepts unchanged schema 1 collected reports and groups by fingerprint plus explicit scope: stripped/casefolded repository across revisions/runs, or a first-seen report index for unknown ownership. Different repositories and distinct unknown reports remain independent; original occurrence metadata is preserved. Synthetic same-name cross-repository fixtures demonstrate the generic summarizer defect; no collision or hidden failure is claimed for current hosted parser reports.

Each parser gains concise agent instructions: evidence before new coverage, preserve binding identity/provenance/completeness, classify oracle strength, one scoped owner/review/final validation, and no new audit solely because prior tests passed. Existing production fixes remain in place; speculative rewrites are excluded.

## Schema 2 module inventory safeguard

The verifier requires `go_modules`: unique normalized relative `go.mod` paths including root `go.mod`, exactly matching regular repository module files. Discovery uses `os.walk` without following symlink directories, excludes only `.git` and `vendor` directories, counts hidden modules and rejects encountered symlink `go.mod` files. Declared files reuse contained-path validation. Missing or stale declarations fail before action outputs. This makes module additions and removals require explicit review, addressing nested modules omitted by root `go test ./...`. It does not infer workflow coverage, execute Go, or parse dependencies. Consumers upgrade manifests and immutable action pins together; existing schema 1 consumers retain the old immutable commit until rollout. Existing anchor and fuzz validation remains required.

## Constraints and acceptance

No parser grammar/API changes, no semantic evaluator replacement, no branch-protection changes, no automated issue/comment/commit bot. Preserve all existing required checks, resource bounds, action pins, cache limits (4096 files/32 MiB), failure retention and scheduled target coverage. Toolkit tests must exercise wrong/missing anchors, source drift, traversal/symlinks, success, minimized failure, no-reproducer failure and deduplication. All six contract manifests must validate, actionlint must pass, hosted required checks must pass before manual merges, and hosted fuzz smoke runs must produce actionable reports. Source and reports contain no absolute local worktree paths.
