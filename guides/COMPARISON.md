# Comparing the two engines

The default engine was faster than merged `main` in 41 of 42 generated
workload runs across two passes. The fallback was faster than the default
in 26 of those runs. Starting a separate process for a small project gives
a different picture. The default took 3 to 22 ms longer than the merged
escript in the four small examples below. Both branch paths include
substantial changes to parsing and discovery.

[Reproduction commands](../tools/compatibility/README.md) · [Engine and limitations](ENGINE.md) · [Extension and quality results](EVOLUTION.md) · [Migration guide](CUTOVER.md)

## What was compared

- **Base** in the timing tables is an independent build of merged `main`
  at `a83fb57cc61427adb2fd904e8a0f445c248d5e53`.
- **Original** is the historical scanner at
  `e1b5b89aeec1450c29b5530e3cbe9938dec4d395`, before #86, #85 and #90.
- **Legacy** and **Next** use the scanner logic at
  `562e671a2d07491c6262904d5edda26015bd3c83`. They share the registry,
  rules, parser fixes and rendering code.
- **Reuse** is the same library call as Next, seeded with an unchanged
  caller-owned snapshot. Every call rediscovers inputs, checks bytes and
  repeats linking, analysis, suppression and policy decisions.

All inputs were repository fixtures or generated examples. No application
dependencies from those inputs were installed. No external project or
production input was part of this comparison.

## Merged main

This table records the comparison of `562e671` against `a83fb57`.
Both builds passed the 363 end-to-end tests from the latter commit
with the two harness adaptations described below. Calls
include repeated scans of a fixture with different output or policy options.

| Comparison | Result |
| --- | --- |
| Coverage | 564 paired calls. Next returned 542 complete, 20 partial and two empty reports. No analysis exceptions. |
| Occurrences | 3,623 on each side including duplicates. Every location, variable, source expression and pair of historical skip hashes agreed. |
| Evidence | Next retained all 116 original traces. On the [paired trace fixture](../test/e2e/trace_corpus_test.exs), the URL paths preserved the existing low grade. An independent controller path raised the shared read to high. |
| Confidence | 24 moved to high, three from high to medium and three from high to low. |
| JSON | 377 of 378 stdout reports agreed in full. The one difference moved the controller input case from low to high. The replay derives that expected report from the frozen JSON and compares every field. |
| Fallback | The sorted occurrences, grades, traces and compared output digests all agreed with the independent merged build. The output comparison covers decoded JSON, sorted editor lines, GitHub annotations and quiet output. |

### Current replay

Run `python3 tools/compatibility/historical.py --main` to compare the
[working tree](../tools/compatibility/historical.py) against `a83fb57`.
The [default helper case](../test/e2e/bin_to_term_test.exs) now resolves
a literal module. In the disposable candidate copy the test expects a
finding in the decoder on line 8 and checks that the warning has cleared.
The original build still has to produce the warning.

Across the 564 calls, the default engine now returns 543 complete, 19
partial and two empty reports. Both engines retain all 3,623 original
occurrences and add this one finding. The default engine preserves all
116 traces and adds a trace for the new site. The replay checks two
changed JSON reports for the default engine and one for the fallback.
Both historical replays validate each JSON report's `sobelow_version`
against the build that produced it. They use the pinned version (`0.19.0`)
for that field in the comparison digest. Expected differences in findings
and grades are derived from the frozen reports.

The [project check tests](../test/e2e/project_check_test.exs) also change
the caller of an unchanged decoder. They cover added and skipped callers,
snapshot reuse, a strict partial report and review invalidation. The
[packaged CLI tests](../test/escript_smoke.sh) check the default and
fallback JSON independently of the library.

## Historical fixtures

Run `python3 tools/compatibility/historical.py` to [repeat the comparison](../tools/compatibility/README.md#replay-the-historical-fixtures).
The [recorder](../tools/compatibility/historical.ex) instruments `ScanCase.scan_io/2` calls from
the 304 end-to-end tests at `e1b5b89`. The recorded run used Elixir 1.20.5
and OTP 29.
For each test and invocation number, we compared the frozen finding log
with the visible `Sobelow.scan/1` results for the same options, before
any legacy skip writes. Both checkouts ran at the same absolute path.
This matters for the historical TLS hashes. The counts include repeated
runs of the same fixture in different formats.

| Observation | Result |
| --- | --- |
| Comparable completed calls | 483 across 276 tests. Three separate write-error cases never returned a legacy report. |
| Occurrences | 3,495 on each side, including duplicates. No missing or added locations, variables, source expressions or changed phash2 or MD5 hashes. |
| Coverage on Next | 473 complete, eight deliberately partial and two empty. |
| Evidence | All 109 recorded traces retained. The 62 SARIF calls gained five traces. Other formats can retain paths internally even when the old engine skipped the analysis. |
| Confidence | 21 occurrences moved to high, three from high to medium and three from high to low. The differences occurred in SARIF and text tests. |
| Output | All 316 JSON stdout reports matched after decoding. The remaining JSON invocation wrote to a file. GitHub and quiet outputs agreed. Compact and Flycheck had the same lines with ordering differences. |
| Presentation | Text omitted a configuration snippet and reflected two changed grades. SARIF changed 25 levels, added five paths, reordered results and marked one partial run unsuccessful. |

The original GitHub test expected an unflagged command to replace a
named log. It was the one failure when first replaying those tests on the
branch. The [current test](../test/e2e/github_test.exs) checks the default
leaves that log alone, compares annotations and explicitly selects the
fallback to inspect the old log. The repeat run used that assertion and
[deterministic names](../test/e2e/skips_file_test.exs) in the generated
line-order fixture. All 304 tests passed on each build with those adaptations.

The ongoing [shared harness](../test/support/scan_case.ex) uses branch Legacy
as its control. Run `MIX_ENV=test mix test test/e2e` for those checks. The
[packaged comparison](../test/integration/cutover.exs) also uses an independent frozen executable
when run by `bash tools/compatibility/evolution.sh`. The newer `quality` case explicitly
[tests the removal](../test/e2e/refinement_test.exs) of a trace after a
missing-key exception. That case was outside the 304 historical tests.

## Executable results

The escript driver compared Original and Next at identical absolute roots.
It checked JSON occurrences with confidence, SARIF results with locations,
primary fingerprints and traces, plus exit codes. It checked Next against
the visible v2 results separately.

| Input | Original | Next | Observed difference |
| --- | ---: | ---: | --- |
| `basic` | 10 | 10 | None |
| `malformed` (checked-in fixture) | 3 | 3 | None |
| `no_router` and `no_router_legacy` | 0 | 0 | None in either project |
| `secrets` | 4 | 4 | None |
| `clean_controls` | 0 | 0 | None |
| [`quality`](EVOLUTION.md) | 15 | 15 | Same locations and hashes. Added four traces and removed one after a known missing-key exception. |
| `all_rules` | 41 | 42 | One high-confidence `Config.Headers` finding and 13 additional traces |
| `all_rules` plus literal dependency versions | 47 | 48 | Same difference, covering all 47 active rules on Next |
| `basic` with one base skip and `--skip` | 9 | 9 | Same suppression and remaining results |
| Top-level script with `--include-scripts` | 0 | 1 | One low-confidence finding on the script's second line |
| Direct controller, ordinary module and a nested `defimpl` | 4 | 3 | Kept all three distinct locations and primary hashes. The implementation no longer appears twice. Only the direct controller gained a request path. |
| `basic` at a literal `[app]` root with a sibling `a` | 3 | 10 | The base expanded the root as a glob and missed seven locations |
| Generated Phoenix | 1,296 | 1,296 | Retained all 240 traced results and added 24 traces |
| Generated HEEx | 4,006 | 4,006 | Retained both traced results and added one trace |

In [the router fixture](../test/fixtures/apps/all_rules/lib/router.ex),
`:accepts` follows another plug in the HTML pipeline. A different pipeline
sets the headers. Both branch engines flag the missing headers in the
first pipeline. Branch Legacy and Next matched all JSON occurrences,
locations and primary hashes across the original seven applications
and the extra dependency case. On the additional `quality` fixture,
the locations and hashes match but the confidence distribution changes.
The two all-rules cases gained traces on Next.
The [rule tests](../test/e2e/rule_migration_test.exs) also compare
both historical hashes and select each rule independently.

A separate copy of `basic` had one extra syntactically broken file. In
non-strict mode both engines returned 10 findings and exited 0, and the
comparison returned 2 for partial coverage. With `--strict`, both commands
exited 2. The original scanner emitted no JSON. Next still returned 10 findings and a
parse diagnostic. The comparison marked the reference unavailable.

### Escript startup and scanning

Each invocation below launches the production escript in a fresh VM.
The table shows median elapsed milliseconds across six measured invocations
per cell on the same machine as the generated runs. After one warm-up, each
of the six possible orders of the three engines ran once. Every invocation
had to exit 0 and reproduce its own decoded JSON, including the expected
count. This measures a warm filesystem, process startup, scanning, rendering
and shutdown. These examples are small. The measurements do not isolate
any one cost.

| Fixture | Base | Legacy | Next |
| --- | ---: | ---: | ---: |
| `basic` | 210.7 | 212.2 | 224.2 |
| `quality` | 191.5 | 193.5 | 213.1 |
| `all_rules` | 204.4 | 202.9 | 218.3 |
| `clean_controls` | 203.2 | 205.8 | 206.2 |

[Raw times](../bench/results/escript-comparison.csv) use `--no-config --private
--strict --no-router --format json --root test/fixtures/apps/NAME`.
The fallback adds `--engine legacy`. Both other invocations omit `--engine`.
Use the [frozen build instructions](../tools/compatibility/README.md#compare-the-engines) for Base.

## Generated workloads

The [harness](../bench/scanner/support.exs) at `562e671` ran in both checkouts on Apple Silicon with
Elixir 1.20.5, OTP 29 and 14 schedulers. The first pass ran Base, Legacy,
Next and Reuse sequentially. A second pass reversed this order. Each
combination had one warm-up, five timed iterations and a separate memory
sample. Each engine used a separate VM for each pass.

Base and Legacy call the Mix task with captured output. Next and Reuse call
the library and renderer directly. The measurements include discovery,
analysis and rendering. They exclude VM startup, fixture creation, the
initial snapshot and report hashing. Timings compare these entry points
and cannot isolate the cost of changing one component.

- Base and Legacy matched all 21 normalized finding and output contracts.
- All four paths returned the same counts. Next matched Base's rendered
  output on 19 of 21 cases. The two changes were Phoenix and HEEx SARIF
  traces. Internal findings differed on those profiles in all three formats
  because Next collects evidence even for quiet and JSON output.
- Next and Reuse matched all 21 finding, rendered output and v2 evidence
  contracts. Both reported complete coverage in every measured iteration.
  The unchanged snapshots eliminated recorded AST parses on the reuse path.

### Timing summary

Each row compares the first entry point to the second across 21 cases.
The percentage is the median of per-case time ratios minus one. A negative
number means a lower time. Each profile and format combination gets equal
weight. The observations are descriptive and small differences can be noise.

| Comparison | Faster cases, first pass | Time change | Faster cases, reverse pass | Time change |
| --- | ---: | ---: | ---: | ---: |
| Legacy vs Base | 21/21 | -23.8% | 17/21 | -21.4% |
| Next vs Base | 21/21 | -16.1% | 20/21 | -17.5% |
| Next vs Legacy | 7/21 | +8.3% | 9/21 | +4.4% |
| Reuse vs Next | 17/21 | -16.6% | 15/21 | -16.9% |

In the first pass, the median quiet pipeline scan took 477 ms on Base,
25 ms on Legacy and 32 ms on Next. Both branch engines index pipe targets
and share source preparation. Next also computes evidence and policy for
every format. The only case slower on Next than Base was quiet output for
many small files in the reverse pass. Legacy was faster than Next on all
three Phoenix workloads in both passes. Next was faster on all three HEEx
workloads. Reuse skipped parsing but took longer than Next on mixed and
Phoenix SARIF and on the small-file JSON and SARIF cases in both passes.

Each cell below shows the first and reverse pass medians in milliseconds.

| Workload | Findings | Base | Legacy | Next | Reuse |
| --- | ---: | ---: | ---: | ---: | ---: |
| mixed/quiet | 2000 | 82.6 / 88.9 | 40.9 / 41.4 | 55.9 / 64.5 | 51.0 / 54.3 |
| mixed/json | 2000 | 96.9 / 324.9 | 59.7 / 62.2 | 75.5 / 81.1 | 66.9 / 67.4 |
| mixed/sarif | 2000 | 144.3 / 174.2 | 110.0 / 127.5 | 122.7 / 143.7 | 155.3 / 148.5 |
| config/quiet | 200 | 83.6 / 89.5 | 70.5 / 75.5 | 76.2 / 79.6 | 55.6 / 55.6 |
| config/json | 200 | 83.8 / 90.2 | 73.7 / 81.1 | 76.9 / 79.4 | 57.2 / 57.7 |
| config/sarif | 200 | 89.3 / 100.1 | 84.7 / 88.5 | 84.2 / 86.0 | 63.6 / 63.6 |
| phoenix/quiet | 1296 | 30.6 / 32.1 | 17.6 / 19.4 | 25.1 / 26.5 | 21.2 / 21.8 |
| phoenix/json | 1296 | 45.0 / 47.8 | 34.0 / 37.6 | 38.8 / 43.3 | 33.5 / 41.1 |
| phoenix/sarif | 1296 | 92.3 / 101.7 | 81.9 / 86.4 | 84.5 / 87.5 | 103.2 / 99.2 |
| pipelines/quiet | 400 | 477.2 / 500.0 | 25.3 / 33.4 | 32.4 / 32.8 | 15.9 / 16.0 |
| pipelines/json | 400 | 485.5 / 497.1 | 31.3 / 39.0 | 36.5 / 38.7 | 29.2 / 26.4 |
| pipelines/sarif | 400 | 483.7 / 526.6 | 46.2 / 51.3 | 44.7 / 47.6 | 29.9 / 29.7 |
| large-functions/quiet | 4000 | 154.8 / 179.1 | 18.9 / 20.9 | 46.0 / 53.0 | 37.7 / 37.3 |
| large-functions/json | 4000 | 197.4 / 213.8 | 63.9 / 68.7 | 84.8 / 94.7 | 70.8 / 71.1 |
| large-functions/sarif | 4000 | 326.1 / 304.4 | 155.8 / 170.4 | 168.8 / 213.6 | 166.8 / 163.1 |
| small-files/quiet | 2000 | 132.4 / 138.8 | 104.7 / 134.2 | 120.2 / 147.0 | 109.2 / 163.5 |
| small-files/json | 2000 | 152.0 / 156.3 | 138.9 / 140.9 | 136.9 / 147.2 | 183.4 / 204.8 |
| small-files/sarif | 2000 | 197.8 / 204.2 | 182.8 / 229.2 | 182.3 / 184.7 | 241.5 / 238.4 |
| heex/quiet | 4006 | 84.8 / 89.4 | 81.1 / 96.4 | 71.2 / 71.5 | 46.5 / 82.5 |
| heex/json | 4006 | 130.0 / 134.2 | 124.1 / 141.9 | 108.3 / 106.6 | 87.5 / 96.1 |
| heex/sarif | 4006 | 227.9 / 236.6 | 218.0 / 243.2 | 208.9 / 227.3 | 167.5 / 189.4 |

[Measurements in CSV](../bench/results/engine-comparison.csv) include time ranges,
median reductions and sampled memory for each pass. VM memory was sampled
every 5 ms on one additional scan per case. This may miss short peaks.
The baseline includes any existing snapshot. A smaller increase does not
imply a smaller total footprint. These numbers measure BEAM memory and
exclude the much larger temporary allocations used to hash complete
finding contracts afterwards. Across both passes, median sampled peaks
were 100.4 MiB on Base, 100.7 MiB on Legacy, 99.4 MiB on Next and 120.9 MiB
on Reuse. The snapshot is held in memory during the reuse measurements.

### Replay the saved contracts

Use a disposable checkout of `60bde2b` (Sobelow 0.19.0) with Elixir 1.20.5
and OTP 29 to reproduce these files. The scanner version appears in the
rendered reports and versioned evidence, so another build can change
their digests even when every finding agrees. The
[merged base reference](../bench/results/base-elixir-1.20.5-otp-29.json) checks both
historical hashes, normalized findings and rendered output. The
[Next reference](../bench/results/next-elixir-1.20.5-otp-29.json) also checks
versioned evidence. The fixture paths and original AST nodes are covered
by the tests. For a current comparison, use the
[scanner benchmark](../bench/scanner/README.md#measure-generated-workloads)
to capture fresh results with `--engine next --save-reference FILE`. Pass
`--engine reuse --reference FILE` on the same build and workload. Keep the
historical captures unchanged.

PR #85 changed the help text for `SBLW014`. The full SARIF rule inventory
contains that help in all seven workloads. In a temporary replay, restoring
only that rule's original help reproduced all 14 prior output digests across
Base and Next. Only those SARIF digests changed in the saved references.
The finding and v2 evidence digests stayed unchanged.

```sh
# Keep the old harness's temporary files inside the disposable 60bde2b checkout.
(
  set -e
  export MIX_ENV=test
  mix deps.get --check-locked
  scratch=$(mktemp -d "$PWD/replay.XXXXXXXX")
  export TMPDIR="$scratch"
  mix run --no-start bench/scan.exs --profile all --format all --runs 1 \
    --engine legacy --reference bench/results/base-elixir-1.20.5-otp-29.json
  for engine in next reuse; do
    mix run --no-start bench/scan.exs --profile all --format all --runs 1 \
      --engine "$engine" --reference bench/results/next-elixir-1.20.5-otp-29.json
  done
)
```

### Further comparisons

Keep shared fixes independently reviewable. Review every missing result,
confidence or exit change, fingerprint churn and new suppression on a
broader labeled corpus. Measure how often a reported path helps a reviewer
make the correct decision. Include projects with reviewed skips and
mixed-validity inputs. Keep measuring fresh CLI startup separately from
in-process calls. Try snapshots on edit sequences as well as unchanged
files. A speedup on unchanged inputs alone cannot justify enabling them
by default.
