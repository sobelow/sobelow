# Scan benchmarks

See the [cutover checks and migration guide](CUTOVER.md) for the current
default, historical command comparisons and fallback instructions.

For rule authoring, confidence, evidence and review compatibility, start
with [the extension and quality comparison](EVOLUTION.md). Run
`bash bench/evolution.sh` after `mix deps.get` from a trusted checkout with
branch history. It uses the same labeled input on three revisions and
compares the work required to register a check that reports a trace.

For local diagnostics on save, see the [editor benchmarks](editor/README.md).
They compare save latency and memory use for the Mix compiler under
ElixirLS and the standalone language server on generated projects.

For repeated scans, see the [incremental analysis experiment](incremental/README.md).
It compares fresh scans, snapshots and reuse of per-file checks, including
the cost of concurrent requests and how to bound retained state.

## Replay the historical fixtures

Use a trusted checkout with both reference commits in its history, Git,
tar, Python 3.9 or newer and Elixir 1.20.

```sh
mix deps.get
python3 bench/historical.py         # Original scanner at e1b5b89
python3 bench/historical.py --main  # Merged scanner at a83fb57
```

The [driver](historical.py) stages the original tests
and each scanner in turn at the same temporary path. It removes the
directory on exit. Test logs go to stderr. The JSON summary goes to stdout.

The [recorder](historical.ex) pairs completed fixture calls by test,
invocation number, fixture and format. It compares occurrence counts
including duplicates, locations, variables, source expressions, both
historical skip hashes and existing traces. The gate also checks the
distribution of confidence changes, coverage counts, decoded JSON
stdout, editor output lines, quiet output and GitHub annotations.
The `--main` replay also compares the fallback's sorted rows, confidence,
traces and captured output digests to that independent build. For the
default engine, the recorder derives one expected confidence-group change
from the merged controller fixture. Every other JSON field must agree.
Text and SARIF can include new evidence and changed grades. See the
[reviewed differences](COMPARISON.md#historical-fixtures) and packaged
checks for those formats. The fixtures are synthetic. This command does
not need the public source cache.

## Replay public source layouts

Use a trusted Sobelow checkout containing `e1b5b89`, Git, tar, Python 3.9
or newer and Elixir 1.20. The first replay downloads pinned Git objects.
The second uses that cache without network access.

```sh
mix deps.get
cache=$(mktemp -d)
python3 bench/corpus.py --cache "$cache"
python3 bench/corpus.py --cache "$cache" --offline > "$cache/replay.tsv"
diff -u bench/results/corpus.tsv "$cache/replay.tsv"
```

The [manifest](corpus.lock) records repository, commit, subdirectory,
group and expected counts of inputs, definition sites and templates.
Use `--group initial` or `--group holdout` to replay a subset. The
holdout group first ran after the protocol and map fixes. All 17 are
regression cases now. Keep future evaluation projects separate.

The runner reads regular source blobs under `lib`, `web`, `priv` and
`scripts` plus `.html.eex` and `.html.heex` under the first two directories
and direct `config/*.exs` files. It reads `mix.exs` only for metadata.
It never checks out or runs a target or installs its dependencies.
Each project gets two fresh VMs.

1. [Original discovery](frozen_layout.exs) runs on the unmodified scanner
   at `e1b5b89` with an empty category list. It records locations and
   digests of definitions with their controller context, templates and
   parsed configuration. No checks run.
2. In a temporary branch build the runner replaces all selectable checks
   with two [input probes](layout_probe.ex). The [driver](corpus.exs)
   verifies the inventory. Both CLI invocations enable Mix task sources
   and scripts. The default must agree with the library using new and
   reused inputs. The only extra observations allowed on the default are
   independently enumerated top-level script bodies.

The driver checks the old and new inputs against a separate syntax walk.
It requires every original location and verifies the syntax of each new
definition inside its protocol or implementation. Only a nested `defimpl`
moving into its own scope can change an existing digest. The driver
reconstructs both versions of the enclosing expression to check that
difference. A controller classification change fails this comparison.

The [recorded TSV](results/corpus.tsv) includes the base input count
(`.ex` files and HTML templates), `def` and `defp` sites including multiple
clauses and protocol declarations, and separate script and config counts.
The scanned count sums base inputs, visible scripts and selected configs.
The eight excluded configs are for development or tests. Hidden files
are outside discovery. Project descriptors are outside the file totals.

`frozen_definitions` includes script definitions. Add `added_impl` and
`added_protocol` to this column to get `definitions` plus `script_definitions`
on the branch. `split_impl` counts changed enclosing expressions. It does
not add to the definition total.

The replay also fails on a missing or extra branch probe observation,
changed probe inputs or historical hashes between the two CLI engines,
different JSON rows, incomplete analysis, or different fresh and reused
reports. It exercises real source shapes and dispatch. It gives no
estimate of vulnerability prevalence, detection accuracy or production
scan speed. Use the labeled fixtures below for
rule behavior.

## Compare the engines

Start with a trusted checkout of this branch. Use the same immutable project
roots for both engines. The comparison runs escripts with `--private` and
`--no-config`, never writes a skip file and keeps scanner diagnostics on
stderr. The report contains file names, rule IDs and summaries. Treat it
and the diagnostics as potentially private.

```sh
mix deps.get
MIX_ENV=prod mix escript.build
MIX_ENV=test mix run --no-start bench/compare.exs test/fixtures/apps/*
```

This selects the branch's `legacy` and `next` engines explicitly. Shared fixes affect
both. To measure changes relative to the original, build the exact base in
a separate directory. Retain the comparison JSON with the executable hashes.

```sh
# Use the merged main for the current matrix. For the original packaged
# comparison, set base=e1b5b89aeec1450c29b5530e3cbe9938dec4d395 instead.
base=a83fb57cc61427adb2fd904e8a0f445c248d5e53
comparison_dir=$(mktemp -d)
mkdir "$comparison_dir/base"
git archive "$base" | tar -x -C "$comparison_dir/base"
(
  cd "$comparison_dir/base"
  mix deps.get
  MIX_ENV=prod mix escript.build
)
MIX_ENV=test mix run --no-start bench/compare.exs \
  --reference "$comparison_dir/base/sobelow" \
  --out "$comparison_dir/difference.json" test/fixtures/apps/*
```

Supply one or more project roots as positional arguments. Use `--candidate`
to specify a different trusted build. `--skip`, `--only`, `--include-scripts`,
`--include-mix-tasks`, `--threshold`, `--exit` and `--strict` apply to both
scanners. Compare conventional umbrella children as separate roots here.
Check the aggregate `--workspace` behavior separately.

The tool compares JSON occurrences and SARIF result multisets. It reports
added and removed findings, changed confidence and possible line moves.
A possible move pairs a single unmatched occurrence on each side with the
same file, rule and other JSON fields. Ambiguous changes stay separate.
It also compares locations, historical SARIF fingerprints and traces,
including duplicate counts. It checks candidate SARIF keys against v2 and
reports coverage, evidence, suppressions and both scanners' exit codes.

| Comparison status | Exit |
| --- | --- |
| Complete comparison, including differences by default | 0 |
| Complete with differences and `--fail-on-change` | 1 |
| A report is missing, inconsistent, empty or partial | 2 |

A scan with zero findings and complete coverage is a valid comparison.
The reference has no v2 coverage counters. `reference_coverage.status` is
`reported` when it produced consistent counts and exits with no recorded
failures. A SARIF parse or read failure makes the comparison partial even
if the reference marked the invocation successful. Silent omissions in
older builds still require review.
A reference that halts before rendering has no comparable findings.
The candidate still runs and its policy and coverage remain in the report.

Read [the engine design](ENGINE.md) and the [measured comparison](COMPARISON.md)
before deciding what to run on a broader corpus.

## Compare peak process memory

[The source memory benchmark](source_memory.py) runs two trusted production
escripts against the same temporary, generated files. Build each revision
with `MIX_ENV=prod mix escript.build`. Use Python 3.9 or newer on Linux or
macOS and pass the reference build first.

```sh
python3 bench/source_memory.py /path/to/reference/sobelow ./sobelow --runs 3
```

Each workload has 1,000 modules with 25 functions apiece plus a controller
and a helper. The workloads cover pipelines, controller actions and pipelines
with a project-wide check. Each scan starts a fresh VM. The driver requires
complete coverage, one high-confidence finding and equal decoded JSON v2
reports. It prints median peak resident memory and elapsed time for each
build, including VM startup. Allow several GiB of free memory for the
reference build. Runtime, allocator and scheduler count affect the results.

## Measure generated workloads

```sh
# One source/config profile, quiet output; defaults to five measured runs.
MIX_ENV=test mix run --no-start bench/scan.exs

# All workloads and output formats. Memory sampling runs separately.
MIX_ENV=test mix run --no-start bench/scan.exs --profile all --format all --memory

# Capture a reviewable reference before editing the analyzer.
MIX_ENV=test mix run --no-start bench/scan.exs --profile all --format all --save-reference /tmp/scan-contracts.json --out /tmp/before.json

# Reject any changed findings or rendered output after editing.
MIX_ENV=test mix run --no-start bench/scan.exs --profile all --format all --reference /tmp/scan-contracts.json --out /tmp/after.json
```

Selections are `--profile mixed|config|phoenix|pipelines|large-functions|small-files|heex|all`
and `--format quiet|json|sarif|all`. `--files` and `--endpoints` customize only
`mixed`; `--runs` controls measured iterations. Dimensions must be positive.

The script generates source-only applications in unique temporary directories
and removes them, including on failures. No target code is compiled or executed.
Each combination warms module loading, then measures independent scans.
Only the explicit reuse mode carries prepared file data between calls.
Timing includes discovery, preparation, checks, collection and output.
It excludes Mix startup, compilation, fixture generation and contract hashing.

Every measured iteration must produce the same findings and output. References
require the same Elixir version and OTP major version. They compare all
Finding fields present on the original revision, including both skip hashes
and original function and call ASTs, plus the rendered report. The harness
normalizes root paths in filenames and trace steps and canonicalizes maps
before hashing. Older captures can have path-dependent trace hashes. Run the
same branch harness from both trees to distinguish those from real changes.

The benchmark script defaults to `--engine legacy`. Use `--engine next`
for a fresh scan or `--engine reuse` for unchanged files using the same
immutable snapshot. The two new paths also
require complete scans and hash `json-v2` evidence outside the timed region.
Use `--reference` to compare unchanged reuse with a fresh capture. For a
candidate expected to change findings, collect a separate reference first
and inspect each difference.

```sh
# Continue in the same shell as the a83fb57 build above.
harness="$PWD/bench/scan.exs"
run_matrix() {
  MIX_ENV=test mix run --no-start "$harness" --profile all --format all \
    --runs 5 --memory "$@"
}
(
  cd "$comparison_dir/base"
  run_matrix --engine legacy --save-reference "$comparison_dir/base-ref.json" \
    --out "$comparison_dir/base.json"
)
run_matrix --engine legacy --reference "$comparison_dir/base-ref.json" \
  --out "$comparison_dir/legacy.json"
run_matrix --engine next --save-reference "$comparison_dir/next-ref.json" \
  --out "$comparison_dir/next.json"
run_matrix --engine reuse --reference "$comparison_dir/next-ref.json" \
  --out "$comparison_dir/reuse.json"
```

The legacy measurement uses the Mix task with captured output. The two next
paths use `Sobelow.scan/1` and `Report.render/3` directly. All include rendering
and exclude VM startup. Avoid concurrent jobs during timing. Hashing full
ASTs for the large-functions workload can use substantially more memory than
the timed scan. The [comparison notes](COMPARISON.md) explain the limits.

`--memory` samples total BEAM VM memory every 5 ms during a separate scan. It
reports baseline, sampled peak and increase. Sampling can miss short peaks;
allocator/GC state and other VM processes affect the readings. Memory sampling
and hashing do not run inside the reported timing measurements. Reductions are
whole-VM counters around the timed scan, so background work can affect them.

## Workloads

| Profile | Generated work |
| --- | --- |
| mixed | 200 files, ten `File.read/1` functions each, 400 endpoint settings |
| config | 20 files, ten functions each, 4,000 endpoint settings |
| phoenix | 24 controllers, five render actions plus response/inline HEEx functions each; 24 templates with EEx, body/attribute interpolations, comments and disabled regions |
| pipelines | 40 files, ten functions each, twenty pipe stages before a sink |
| large-functions | 10 files, two functions each, 100 groups of aliases, file sinks and conditional atom sinks per function |
| small-files | 1,000 files, two functions each |
| heex | One controller and a template with 4,000 alternating body/attribute interpolations |

These are synthetic stress profiles, not production throughput guarantees.
The large-function case intentionally emits many findings sharing a large
function AST, exercising collection and source retention. It exaggerates the
benefit of deduplicating that source compared with ordinary projects.

## Historical results before the engine comparison

Local macOS on Apple Silicon, Elixir 1.20.4 / OTP 29, 14 schedulers. Baseline
medians use three measured runs; optimized medians use five. The baseline is the
feature branch before this speed batch, including the earlier functionality
improvements. These results do not compare against an unchanged 0.15.0 release.

| Profile | Format | Before ms | After ms | Ratio | Findings |
| --- | --- | ---: | ---: | ---: | ---: |
| mixed | quiet | 47.721 | 23.198 | 2.06x | 2000 |
| mixed | json | 67.476 | 41.971 | 1.61x | 2000 |
| mixed | sarif | 115.711 | 87.575 | 1.32x | 2000 |
| config | quiet | 34.745 | 31.883 | 1.09x | 200 |
| config | json | 37.310 | 33.698 | 1.11x | 200 |
| config | sarif | 44.602 | 42.043 | 1.06x | 200 |
| phoenix | quiet | 120.501 | 17.233 | 6.99x | 1200 |
| phoenix | json | 131.434 | 29.106 | 4.52x | 1200 |
| phoenix | sarif | 162.481 | 57.075 | 2.85x | 1200 |
| pipelines | quiet | 105.828 | 21.095 | 5.02x | 400 |
| pipelines | json | 110.140 | 25.562 | 4.31x | 400 |
| pipelines | sarif | 128.484 | 34.988 | 3.67x | 400 |
| large-functions | quiet | 2019.417 | 25.678 | 78.64x | 4000 |
| large-functions | json | 2342.193 | 66.654 | 35.14x | 4000 |
| large-functions | sarif | 2600.385 | 143.220 | 18.16x | 4000 |
| small-files | quiet | 122.529 | 74.332 | 1.65x | 2000 |
| small-files | json | 118.148 | 93.585 | 1.26x | 2000 |
| small-files | sarif | 172.966 | 137.427 | 1.26x | 2000 |
| heex | quiet | 245.254 | 89.825 | 2.73x | 4006 |
| heex | json | 279.050 | 134.336 | 2.08x | 4006 |
| heex | sarif | 388.825 | 232.895 | 1.67x | 4006 |

Raw captures: [before](results/before.json), [after](results/after.json).
The original timing capture used noncanonical serialization for full Finding
maps; those unstable digests are omitted from `before.json`. Its canonical output
hashes and finding counts match the later qualification. Complete canonical
Finding contracts were separately checked against the prior parsing,
metadata, HEEx, fingerprint and collection paths, then matched by all 21
optimized workload/format combinations. The qualified reference is
[contracts-elixir-1.20.4-otp-29.json](results/contracts-elixir-1.20.4-otp-29.json).

For example, on the captured runtime:

```sh
MIX_ENV=test mix run --no-start bench/scan.exs --profile all --format all --reference bench/results/contracts-elixir-1.20.4-otp-29.json
```

The changes share function call/pipe/parameter analysis, consume HEEx closing
brace candidates incrementally, retain each function source once per finding
batch, reuse sorted reports and counts, prepare files with bounded concurrency,
and pass smaller lexical contexts. Skip lookups use scan-local ETS state. Cache
statistics use per-worker counters to avoid a shared hot key.
Module definitions nested inside functions, attributes or other captured
declarations retain the existing metadata extraction path and its rewritten AST.

Lexical keys use exact deterministic binary encoding where supported, preserving
original ASTs in findings. Older OTP releases retain the original AST lookup
keys when that encoding option is unavailable. The compatibility fallback is
covered by unit tests; the full older Elixir/OTP matrix still requires CI.

Performance thresholds are not asserted in CI. For a different checkout/runtime,
compile first, use matching dimensions/formats, and review complete contracts
before interpreting timings. Cross-release changes can legitimately add findings
and make a throughput comparison involve different analysis work.

## Earlier release comparison

Before this speed batch, the original simpler benchmark recorded these five-run
medians on the same runtime:

| Original profile | Release `4eb7d16` | Earlier feature branch | Findings |
| --- | ---: | ---: | ---: |
| 200 source files, 400 endpoint settings | 47.253 ms | 47.617 ms | 2,000 |
| 20 source files, 4,000 endpoint settings | 119.007 ms | 32.061 ms | 200 |

Those measurements qualified the earlier per-scan parsing cache, and did not
cover the expanded template, pipeline, large-function or output workloads.
