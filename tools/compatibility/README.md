# Compatibility checks

Run these commands from the root of a trusted Sobelow checkout. Use
[the comparison driver](#compare-the-engines) to compare two builds on
the same inputs. The historical replays also require Git history.

For rule authoring, confidence, evidence and review compatibility, see
[the extension and quality comparison](../../guides/EVOLUTION.md). Run
`bash tools/compatibility/evolution.sh` after `mix deps.get`. It uses the same labeled
input on three revisions and compares the work required to register a
check that reports a trace.

## Qualify a project

Run the [local check](qualify.exs) from the trusted scanner checkout, once
per Mix root. Stop writers until it exits. Use `--workspace` for a conventional
umbrella. The script never builds or edits the target.

```sh
MIX_ENV=prod mix escript.build
elixir -pa _build/prod/lib/jason/ebin -pa _build/prod/lib/sobelow/ebin \
  tools/compatibility/qualify.exs --root test/fixtures/apps/quality \
  --max-cache-bytes 16777216 --timeout-ms 120000
```

It requires a complete starting scan, compares cold and warm feedback
with that start, runs a fresh final check and confirms freshness. Exit 0
requires matching comparison results and CI decisions, a cache within
budget and a passing host decision. Exit 2 blocks qualification. Review
coverage, diagnostic counts, checks reused, evictions and elapsed time.
Zero reused checks means the run did not demonstrate a cache hit.
`vm_bytes` samples BEAM memory after a phase. Use a process monitor for
peak resident memory. The cache defaults to 16 MiB in this experiment.

Repeat with `--max-cache-bytes 0` for fresh feedback or with explicit
[analysis limits](../../AGENT_INTEGRATION.md#analysis-limits) to evaluate
a budget on the same tree. Keep the measurements private. The script
prints aggregate JSON lines and omits paths, source and finding records.
Use the [integration tests](../../test/integration/README.md#offline-replay)
to check edits on disposable inputs.

## Replay the historical fixtures

Use a trusted checkout with both reference commits in its history, Git,
tar, Python 3.9 or newer and Elixir 1.20.

```sh
mix deps.get
python3 tools/compatibility/historical.py         # Original scanner at e1b5b89
python3 tools/compatibility/historical.py --main  # Merged scanner at a83fb57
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
The recorder checks `sobelow_version` against each build's Mix version
before using the two pins' version (`0.19.0`) for the JSON digest.
The `--main` replay also compares the fallback's sorted rows, confidence,
traces and captured output digests to that independent build. For the
default engine, the recorder derives one expected confidence-group change
from the merged controller fixture. Both current engines also resolve
a literal module returned by a default helper. The recorder checks that
single new finding against the expected file, line, variable, grade and
rule. The two engines must agree on the site and both fingerprints.
The default engine also supplies a trace. Every other JSON field must agree.
Text and SARIF can include new evidence and changed grades. See the
[reviewed differences](../../guides/COMPARISON.md#historical-fixtures) and packaged
checks for those formats. The fixtures are synthetic. This command does
not need the public source cache.

## Replay public source layouts

Use a trusted Sobelow checkout containing `e1b5b89`, Git, tar, Python 3.9
or newer and Elixir 1.20. The first replay downloads pinned Git objects.
The second uses that cache without network access.

```sh
mix deps.get
cache=$(mktemp -d)
python3 tools/compatibility/corpus.py --cache "$cache"
python3 tools/compatibility/corpus.py --cache "$cache" --offline > "$cache/replay.tsv"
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

The [recorded TSV](../../bench/results/corpus.tsv) includes the base input count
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
MIX_ENV=test mix run --no-start tools/compatibility/compare.exs test/fixtures/apps/*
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
MIX_ENV=test mix run --no-start tools/compatibility/compare.exs \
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

A candidate's SARIF invocation must agree with its v2 coverage status.
A failed invocation or a blocking notification alongside a complete v2
report makes the comparison `inconsistent`. A missing-router warning alone
is allowed. The comparator also checks the v2 suppression count, the
unsuppressed counts by confidence, the visible grades in both JSON formats
and the exit decision. The display and exit thresholds apply independently.

Missing or malformed comparison inputs make the report `unavailable`.
The error identifies the scanner, format and process exit. These checks
cover the fields used for comparison, including candidate SARIF locations
and trace steps. They do not validate the full JSON or SARIF schemas.
Older references can omit invocations, locations and partial fingerprints.

Read [the engine design](../../guides/ENGINE.md) and the [measured comparison](../../guides/COMPARISON.md)
before deciding what to run on a broader corpus.
