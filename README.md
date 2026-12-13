# Parser testkit

Small Python standard-library tools for CraftedSignal parser repositories. Each language owns its grammar, semantic tests and oracle. This toolkit verifies source anchors and collects native Go fuzz evidence; it does not certify language conformance or execute parser tests.

Requires Python 3.9 or newer. No packages to install.

## Contract anchors

```sh
python3 scripts/verify_contract.py --root /path/to/checkout --manifest .github/parser-contract.json
```

A version 2 JSON manifest contains:

```json
{
  "schema_version": 2,
  "go_modules": ["go.mod", "tools/generator/go.mod"],
  "language": "example",
  "evidence_files": {"truth_test.go": "<64 lowercase hex SHA-256 characters>"},
  "capabilities": [{
    "id": "example.truth",
    "contract": "A bounded language-specific claim.",
    "declared_status": "partial",
    "evidence_strength": ["semantic"],
    "evidence": [{"path": "truth_test.go", "symbol": "TestTruth", "what_it_asserts": "Independent expected truth values."}],
    "remaining_gap": "No vendor execution comparison."
  }],
  "fuzz_targets": ["FuzzTruth"]
}
```

`go_modules` is a required nonempty array of unique normalized checkout-relative `go.mod` paths, including root `go.mod`. It must exactly match regular module files discovered without following symlink directories. Only `.git` and `vendor` directories are excluded, at any depth; hidden tool modules count. Encountered symlink `go.mod` files and declared paths with symlink components are rejected. Added modules require declarations; removed modules require removing stale declarations. Inventory failures report sorted missing and stale paths and emit no outputs. This enforces explicit module review; it does not inspect workflow YAML or prove that CI ran commands for every module. It never runs Go or parses dependencies. This revision requires schema 2; schema 1 consumers can retain their previously reviewed immutable toolkit commit until upgraded.

Statuses are `supported`, `partial`, `unsupported`, `unspecified`. Evidence kinds are `semantic`, `shape`, `syntax`, `robustness`, or `none` alone. IDs are unique ASCII identifiers allowing dots and hyphens. Evidence paths must be listed in `evidence_files`; all listed files must have exact hashes. Paths must be normalized, relative, contained regular files without symlink components. Every Go `_test.go` evidence symbol must name a real top-level function, including helper functions. Comments and string examples are ignored. Documentation symbols are descriptive prose. Fuzz targets are unique `Fuzz…` names that exist as functions in checkout test sources. Source validation checks presence, not compilation or execution.

The composite action exposes `fuzz-targets`, a compact JSON array for a downstream job matrix, only after validation succeeds. Optional CLI `--github-output PATH` writes the same output. Pin this repository's actions to a reviewed full commit SHA:

```yaml
- id: contracts
  uses: CraftedSignal/parser-testkit/contracts@<full-commit-sha>
  with:
    manifest: .github/parser-contract.json
```

## Real-query compatibility reports

The verifier compares native parser results against a separately reviewed manifest of corpus occurrences and API calls. It checks pinned source bytes and the tested checkout's `HEAD`, but **source hashes do not prove that the manifest enumerates every query in a source file**. Corpus enumeration requires independent review and adapter tests. Until those exist, a passing report does not establish full corpus coverage.

```sh
python3 scripts/compatibility_report.py --root /path/to/checkout \
  --manifest .github/real-query-corpus.json --results compatibility/results.jsonl \
  --output compatibility/report.json --revision "$(git -C /path/to/checkout rev-parse HEAD)" --gate inventory
```

The version 1 manifest contains `language`, `source_files` (normalized relative paths mapped to SHA-256), and a nonempty `cases` array. Each case has a unique `case_id` of `source/path:original_index` (zero-based), `input_sha256` for the exact UTF-8 input bytes, `classification` (`query`, `control`, or `unresolved`), `provenance` (`verified` or `unresolved`), and a nonempty unique `apis` array. Optional display names are not identity. Controls also require a nonempty `classification_evidence` string and an `expected_errors` string array and `expected_expression_incomplete` boolean, independently reviewed. Repeated queries are separate occurrences even if their hashes or names match.

The required `--revision` is the externally supplied full 40-character expected checkout commit; the verifier compares it with checkout `HEAD` and each result revision. The corpus manifest does not contain its own commit identity. The JSONL results must contain exactly one row for each manifest case/API pair: `case_id`, `api`, `input_sha256`, `parser_revision`, `errors` (string array), `expression_incomplete` and `expression_present` (booleans), `condition_count` (nonnegative integer), `internal_failure` (boolean), `consumption` and `correctness` (`verified`, `failed`, or `unverified`), `expectation_id` (string or null), `evidence_refs` (string array), and `raw_result` (the complete serialized public result). Retain the JSONL file for offline triage. The verifier checks identity and independent projection evidence; independent review must substantiate classification, consumption and expectation correctness. Counts and empty results alone prove neither consumption nor correctness.

The inventory gate requires the exact declared case/API results and no internal failures; ordinary parser diagnostics and incomplete expressions remain reported debt. The strict gate additionally requires resolved classification and provenance, verified consumption and independently supported correctness on every cell, no unqualified incomplete query output or query diagnostics, and exact expected errors and incompleteness for controls. At least one query is required. Controls do not contribute query support. Use `--gate strict` for the release-readiness check: it fails while any such debt remains. Structural corruption fails either gate. Paths must be checkout-relative, normalized, and free of symlink components; output must not overwrite an input or source file. Once the output is confirmed separate from the manifest, results, and every declared source, any previous report is removed before validation continues, so a failed run cannot leave a stale green report there. If that safety cannot be established, the output is left untouched; consumers must honor the command exit status.

### Independent whole-result projections

Ordinary query cells require an independently authored expectation artifact for strict support. Add the optional manifest member `projection_expectations` with exactly `format: "case-api-raw-v1"`, `path`, and `review_evidence_ref`. Both files must be separate checkout-relative files pinned in `source_files`, distinct from the manifest, results, and corpus files. The review reference pins review provenance; its hash cannot prove independence or correctness of the expectation.

The UTF-8 JSONL artifact contains exactly one record for each ordinary query occurrence with eligible API cells. Each record has `case_id`, `input_sha256`, and an `expectations` object mapping each eligible API to exactly `expectation_id` and non-null `expected_raw_result`. IDs are nonblank and unique. Optional `query`, `classification`, and `provenance` must agree with the input hash and manifest; other case annotations are opaque. The artifact must cover the complete ordinary query/API matrix, excluding controls, unresolved cases, and APIs with schema-unknown expectations. Partial, duplicate, extra, malformed, or unpinned artifacts fail structurally.

The verifier compares the entire native raw result recursively with the pinned expectation: object key order is irrelevant, arrays remain ordered, types are distinct, and numeric tokens must match exactly (`1`, `1.0`, and `1e0` differ). A matching result can establish projection verification even when native correctness is unverified; native correctness failure and a conflicting non-null expectation ID remain failures. Native evidence strings do not select expected data. Consumption, revision, classification, provenance, diagnostics, incompleteness, and internal failures remain independent checks. Schema-unknown cells retain their separate qualifications.

Without an artifact, inventory still reports the complete native matrix, but ordinary cells carry explicit projection debt and strict support fails. This intentionally tightens `strict_pass`, `support_complete`, `failure_case_ids`, and `semantics_unverified` compared with declaration-only reports; there is no legacy strict fallback. Projection counts and sorted failure reasons describe comparison debt, while occurrence and API-cell counts distinguish queries, controls, and unresolved cases. Equality and review-byte pins do not prove source enumeration, native capture fidelity, or backend execution semantics. Retained native results are not rewritten.

### Explicit schema unknowns

The report's `explicit-schema-unknown-v1` policy permits an incomplete **query** result only when a specific missing catalog fact is independently supported and the complete extraction is correct. The manifest case may contain `schema_unknown_expectations`, mapping an API to an object with `expectation_id`, `review_evidence_ref`, `expected_raw_result`, and a nonempty `unknowns` array. The reference must name a separate review artifact pinned in `source_files`; it must not be the corpus source, manifest or results file. The expected raw result is the **entire independently authored public result**, not a captured parser baseline. The result row supplies matching `expectation_id`, includes the review path in `evidence_refs`, and supplies its observed `schema_unknowns` descriptors.

Each expected and observed descriptor has exactly `kind` (`output_schema` or `field_binding`), `raw_pointer` (RFC 6901 JSON Pointer), `source_span` (`start`, `end`, `unit`), and nonblank `scope_id`. Offsets are nonnegative integer UTF-8 byte offsets, with `start < end` and `unit` equal to `utf8_bytes`. Locations must be unique within each list. This version accepts pointers only when they resolve to JSON null in the actual native public result. Do not rewrite or wrap a native result to manufacture null: other representations remain unqualified debt. The verifier checks span types, ordering and unit, not bounds or meaning, because it has only the input hash.

The full expected and observed raw results, descriptors, scope, expectation ID and review reference must match exactly. Verified original-input consumption, verified **full extraction correctness**, resolved query classification and provenance, and no query errors or internal faults remain mandatory. Independent review and native assertions must establish that every predicate, literal, operator, Boolean relationship and source owner is preserved and that the unknown reflects only a missing catalog fact; the verifier checks binding and equality, not semantic meaning or oracle independence. Controls cannot use this exception. Unmatched unknowns remain strict-gate debt. The report retains raw incompleteness counts and separately counts cases with unknowns, qualified cases, and cases with unknown debt. A strict pass under this policy does not establish catalog knowledge or backend equivalence.

## Fuzz artifacts

Run your existing bounded native Go fuzz command, retain its raw log and exit code, and let the original step fail when the command fails. Call collection with `if: always()` so failed and skipped runs remain visible:

```yaml
- if: always()
  uses: CraftedSignal/parser-testkit/fuzz-report@<full-commit-sha>
  with:
    target: ${{ matrix.target }}
    corpus: .fuzz-cache/${{ matrix.target }}
    artifact: fuzz-artifacts/${{ matrix.target }}
    log: fuzz-logs/${{ matrix.target }}.log
    exit-code: ${{ steps.mutation.outputs.exit-code }}
```

Action inputs enter shell commands through environment variables. Both actions use `GITHUB_WORKSPACE` as the checkout. The collector itself never suppresses a failing mutation step. Artifact upload and cache actions remain the caller's responsibility and should also run on failure.

```sh
python3 scripts/fuzz_report.py collect \
  --target FuzzTruth --corpus .fuzz-cache/FuzzTruth \
  --artifact fuzz-artifacts/FuzzTruth --log fuzz-logs/FuzzTruth.log \
  --exit-code 1 --root /path/to/checkout
```

`--corpus` is one target's mutable cache. Collection prunes it in place to the newest 4096 regular files fitting within 32 MiB (mtime descending, relative name breaks ties), then copies retained files to `artifact/cache/TARGET/`. Files that do not fit are deleted from the cache. It copies all regular files from `checkout/testdata/fuzz/TARGET/` to the same relative artifact location, independently of the cache cap, preserving checked-in and failing inputs. Symlink files/directories inside corpora are ignored; explicit symlink path components are rejected. Local CLI path arguments must be canonical and symlink-free; on macOS, resolve `/tmp` and `/var` aliases to their real paths before invoking the collector. Artifact and corpus paths must not overlap. On retry it replaces only its own target cache, target testdata, raw log and report outputs.

Artifacts include raw `fuzz.log` when present and `report.json`. The version 1 report records GitHub repository/revision/run URL, actual `go version` output when available (otherwise null), target, numeric exit code (or null), log presence, corpus counts/bytes, and verified reproducers. Reproducers contain artifact-relative paths, file SHA-256, target-scoped stable fingerprint and an exact Go replay command. Fingerprints are SHA-256 of ASCII target, a NUL separator, and corpus file bytes. This fingerprint identifies raw input for a target, without repository or revision; it does not establish that independent repositories share a failure.

Outcomes:

- `success`: mutation exit code zero and raw log present.
- `counterexample`: nonzero exit with a verified native reported input.
- `failure_without_reproducer`: nonzero exit without a verified input, including deadlines, panics or build failures.
- `not_run`: empty exit code, including when an earlier workflow step prevented mutation.
- `collection_error`: zero exit code but missing log; the collector writes the report and exits nonzero.

Only exact native `Failing input written to testdata/fuzz/TARGET/HEX` or `--- FAIL: TARGET/HEX (...)` diagnostics identify inputs. The target must match exactly, HEX must be lowercase hex of length 16–64, and the regular nonsymlink file must exist beneath the checkout's target corpus. Replay suggestions, unrelated targets and ordinary seeds are not evidence of failure. No parser code is executed during collection; `go version` is the only external command.

## Group downloaded reports

Keep each downloaded report beside its artifact tree:

```sh
python3 scripts/fuzz_report.py summarize downloaded/run-a/report.json downloaded/run-b/report.json
```

The version 2 JSON summary accepts version 1 reports and groups verified corpus fingerprints within an explicit `scope` on each counterexample group. A nonblank repository is stripped and casefolded into `{"kind": "repository", "repository": "owner/repo"}`; reruns and revisions in that repository group together. Different repositories remain independent even when target and bytes match. Repository metadata must be a string or null. Null, missing or blank repository metadata uses `{"kind": "report", "report_index": 1}`, with a first-seen 1-based index for each distinct resolved report path; repeated arguments for that path reuse its scope. These scopes expose no absolute report paths. Groups are ordered deterministically by scope and fingerprint. Original repository/revision/run metadata remains in every report occurrence, and failures without reproducers (including collection errors) are listed separately. Before grouping it verifies every artifact file, SHA-256 and fingerprint. Successful and skipped runs are counted. This command only reads data; it does not replay inputs, judge parser semantics, create issues or invoke tools.

## Development

```sh
python3 -m unittest discover -s tests -v
```

CI has read-only contents access. This toolkit uses the MIT license; consuming parser repositories retain their own licenses.
