# Qualifying a scanner change

The [engine guide](ENGINE.md) explains how requests become reports. This
directory lets maintainers compare independent builds without shipping
another scanner. The last two-engine revision is
[`60bde2b` from #89](https://github.com/sobelow/sobelow/tree/60bde2b19a1b1acada889f847421e32ac45c52b5/bench).
Its default scan is the reference for removal. The original migration notes,
measurements and two-engine comparisons remain at that revision.

Start from a trusted Sobelow checkout. Use a full Git history for the pinned
comparisons, Python 3.9+ for the replay scripts and Elixir 1.20.5 with OTP 29
to reproduce the recorded counts and signatures. Run fixture suites in
sequence because some tests temporarily edit files in their own checkout.

```sh
mix deps.get
MIX_ENV=test mix test.all
MIX_ENV=test mix coveralls.html
MIX_ENV=prod mix escript.build
bash test/escript_smoke.sh
```

The packaged executable must handle all 47 registered checks, 48 occurrences,
18 traces, both historical skip formats and a 1,152-case field matrix.
`extension_test.exs` builds a disposable copy with three additional checks
from `extensions.ex`. They exercise a function, rendering and router inputs
using only the registry and `findings/N`. The test uses that changed build
as a positive control for the comparison driver.

## Compare with the merged default

```sh
bash bench/evolution.sh
python3 bench/historical.py
```

- `evolution.sh` builds two production escripts in temporary directories.
  It compares results, reads skip files and v2 review baselines in both
  directions, checks the field matrix and scores both SARIF reports against the 19 labels in
  `quality_cases.exs`. These checks use synthetic fixtures only.
- `historical.py` runs the archived end-to-end suite. It adds one hook in
  the archived test harness. For each captured request, a separate VM
  loads the candidate production build and reads the same paths and bytes
  before the fixture changes. It compares all report fields except counters
  in `stats` and the caller-owned snapshot. It also compares all eight
  renderers, decoding JSON and SARIF before hashing. The expected 876 calls
  include 801 complete, 21 partial and 54 empty reports, with 4,075 findings,
  189 suppressions and 1,140 findings with paths. This tests the reports.
  The CLI action and exit checks live in the escript suite.
- `review.exs` demonstrates a downstream integration using Jason alone.
  Run `elixir -pa _build/prod/lib/jason/ebin bench/review.exs BASELINE REPORT`
  with a reviewed v2 baseline and its complete `json-v2` report at the low
  display threshold. It rejects duplicate IDs, missing reviews and partial
  coverage. Keep these inputs and the resulting queue private.

## Check a separate build

Use two distinct, trusted escripts that support `json-v2`. Keep the reference
outside the checkout and pass its path as `REFERENCE`. Run in the candidate
checkout after building its production escript.

```sh
elixir -pa '_build/prod/lib/*/ebin' bench/compare.exs \
  --reference "$REFERENCE" --candidate ./sobelow --fail-on-change --strict \
  test/fixtures/apps/basic
```

The driver passes `--private --no-config`. It records executable digests
and compares JSON, SARIF results, v2 decisions, diagnostics, evidence,
suppressions and process exits. It preserves duplicate occurrences. Use
`--only`, `--skip`, `--no-router`, `--include-scripts`, `--include-mix-tasks`,
`--threshold` and `--exit` to mirror the options under review. `--out PATH`
saves the comparison. Treat paths and rule names as private.

| Exit | Meaning |
| --- | --- |
| 0 | Complete and consistent reports, with no change when `--fail-on-change` was supplied |
| 1 | A complete comparison found changes with `--fail-on-change` |
| 2 | Missing, incomplete or inconsistent reports, or no independent executable |

When changing behavior deliberately, preserve the original reference.
Record affected rules, locations, skip identities, confidence, paths and
policy decisions. Add a fixture with the smallest input that explains the
change. Use the fixed revision to distinguish intentional corrections from
regressions introduced by retiring the fallback.

## Replay source layouts

```sh
cache=$(mktemp -d)
python3 bench/corpus.py --cache "$cache" > "$cache/first.tsv"
python3 bench/corpus.py --cache "$cache" --offline > "$cache/replay.tsv"
diff -u bench/results/corpus.tsv "$cache/first.tsv"
diff -u "$cache/first.tsv" "$cache/replay.tsv"
```

The first run fetches missing Git objects for the 17 revisions in
`corpus.lock`. Supply an existing cache with `--offline` to avoid network
access. `--group initial` and `--group holdout` select subsets. Each build
replaces the rule inventory in a temporary scanner with two inert input
probes. The driver checks that inventory before reading the inputs. It
copies ordinary source blobs as data and never runs the target projects.
It compares source locations and digests, discovery counts, CLI output,
fresh reports and snapshot reuse. The TSV records aggregate counts only.
This measures which inputs reach the scanner. It cannot establish detection
quality on those projects.

## Check generated workloads

```sh
work=$(mktemp -d)
reference=bench/results/next-elixir-1.20.5-otp-29.json
MIX_ENV=test mix run --no-start bench/scan.exs --profile all --format all \
  --runs 2 --reference "$reference" --out "$work/fresh.json"
MIX_ENV=test mix run --no-start bench/scan.exs --profile all --format all \
  --runs 2 --reuse --reference "$reference" --out "$work/reuse.json"
```

Each workload runs in a temporary directory. Every sample must complete and
produce the same finding fields, both historical hashes, rendered output
and v2 evidence. `--reuse` supplies a previously prepared snapshot. The
default starts fresh. `--save-reference PATH` deliberately captures a new
reference for the current runtime. Keep it separate until every difference
is understood.

Select one profile by name and a format of `quiet`, `json` or `sarif`.
`--files` and `--endpoints` customize the mixed workload. Measurements
include `Sobelow.scan/1` and rendering. They exclude startup, compilation,
fixture generation and hashing. Use `--memory` to sample total VM memory
every 5 ms during a separate scan. Short peaks can be missed and background
work affects the readings. Measure on an idle machine.

## Workloads

| Profile | Generated work |
| --- | --- |
| mixed | 200 files, ten `File.read/1` functions each, 400 endpoint settings |
| config | 20 files, ten functions each, 4,000 endpoint settings |
| phoenix | 24 controllers, five render actions plus response/inline HEEx functions each, 24 templates with EEx, body/attribute interpolations, comments and disabled regions |
| pipelines | 40 files, ten functions each, twenty pipe stages before a sink |
| large-functions | 10 files, two functions each, 100 groups of aliases, file sinks and conditional atom sinks per function |
| small-files | 1,000 files, two functions each |
| heex | One controller and a template with 4,000 alternating body/attribute interpolations |

These synthetic stress profiles measure repeatability on generated inputs.
The large-function case intentionally emits many findings sharing a large
function AST, exercising collection and source retention. It exaggerates the
benefit of deduplicating that source compared with ordinary projects.
