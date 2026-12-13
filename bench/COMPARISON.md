# Comparing the two engines

The default engine was faster than the frozen build in 35 of 42 generated
workload runs across two passes. The fallback was faster than the default
in 34 of those runs. Starting a separate process for a small project gives
a different picture. The default took 10 to 34 ms longer than the frozen
escript in the four small examples below. Both branch paths include
substantial changes to parsing and discovery.

[Reproduction commands](README.md) · [Engine and limitations](ENGINE.md) · [Extension and quality results](EVOLUTION.md) · [Migration guide](CUTOVER.md)

## What was compared

- **Base** is an independent build of `e1b5b89aeec1450c29b5530e3cbe9938dec4d395`.
- **Legacy** and **Next** use the scanner logic at
  `a7014c66d4d6faa6494ea31894c76e46cff09273`. They share the registry,
  rules, parser fixes and rendering code.
- **Reuse** is the same library call as Next, seeded with an unchanged
  caller-owned snapshot. Every call rediscovers inputs, checks bytes and
  repeats linking, analysis, suppression and policy decisions.

All inputs were repository fixtures or generated examples. No application
dependencies from those inputs were installed. No external project or
production input was part of this comparison.

## Historical fixtures

Run `python3 bench/historical.py` to [repeat the comparison](README.md#replay-the-historical-fixtures).
The [recorder](historical.ex) instruments `ScanCase.scan_io/2` calls from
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
[packaged comparison](cutover.exs) also uses an independent frozen executable
when run by `bash bench/evolution.sh`. The newer `quality` case explicitly
[tests the removal](../test/e2e/refinement_test.exs) of a trace after a
missing-key exception. That case was outside the 304 historical tests.

## Executable results

The escript driver compared the base and Next at identical absolute roots.
It checked JSON occurrences with confidence, SARIF results with locations,
primary fingerprints and traces, plus exit codes. It checked Next against
the visible v2 results separately.

| Input | Base | Next | Observed difference |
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
exited 2. The base emitted no JSON. Next still returned 10 findings and a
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
| `basic` | 237.2 | 245.9 | 250.9 |
| `quality` | 219.1 | 223.2 | 253.2 |
| `all_rules` | 240.7 | 236.1 | 250.4 |
| `clean_controls` | 228.0 | 233.7 | 238.0 |

[Raw times](results/escript-comparison.csv) use `--no-config --private
--strict --no-router --format json --root test/fixtures/apps/NAME`.
The fallback adds `--engine legacy`. Both other invocations omit `--engine`.
Use the [frozen build instructions](README.md#compare-the-engines) for Base.

## Generated workloads

The [harness](support.exs) at `a7014c6` ran in both checkouts on Apple Silicon with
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
| Legacy vs Base | 21/21 | -19.3% | 20/21 | -18.6% |
| Next vs Base | 18/21 | -16.1% | 17/21 | -7.4% |
| Next vs Legacy | 4/21 | +9.4% | 4/21 | +15.0% |
| Reuse vs Next | 17/21 | -16.4% | 15/21 | -14.4% |

The first quiet pipeline scan took 538 ms on Base, 30 ms on Legacy and
38 ms on Next. Both branch engines index pipe targets and share source
preparation. Next also computes evidence and policy for every format.
In both passes Next was faster than Legacy on the three HEEx workloads.
Next was slower than Base on quiet and JSON Phoenix output and on config
SARIF. Reuse skipped parsing but took longer than Next on mixed and
Phoenix SARIF and on the small-file JSON and SARIF cases in both passes.

Each cell below shows the first and reverse pass medians in milliseconds.

| Workload | Findings | Base | Legacy | Next | Reuse |
| --- | ---: | ---: | ---: | ---: | ---: |
| mixed/quiet | 2000 | 84.1 / 82.6 | 60.2 / 45.0 | 80.2 / 71.5 | 63.9 / 61.6 |
| mixed/json | 2000 | 103.6 / 99.2 | 85.1 / 66.5 | 96.0 / 85.5 | 90.0 / 75.3 |
| mixed/sarif | 2000 | 158.0 / 147.5 | 140.6 / 120.0 | 146.9 / 136.9 | 178.2 / 174.5 |
| config/quiet | 200 | 86.9 / 83.1 | 84.2 / 80.3 | 84.3 / 81.1 | 63.0 / 62.9 |
| config/json | 200 | 90.6 / 86.1 | 85.1 / 79.4 | 88.7 / 82.2 | 65.6 / 66.5 |
| config/sarif | 200 | 95.2 / 91.1 | 94.0 / 92.6 | 96.0 / 91.7 | 80.2 / 70.0 |
| phoenix/quiet | 1296 | 32.9 / 30.6 | 20.9 / 20.8 | 34.6 / 31.0 | 24.8 / 24.4 |
| phoenix/json | 1296 | 48.6 / 45.4 | 38.4 / 36.7 | 48.8 / 45.7 | 47.6 / 47.1 |
| phoenix/sarif | 1296 | 97.8 / 92.9 | 88.3 / 85.8 | 94.9 / 91.1 | 112.3 / 124.3 |
| pipelines/quiet | 400 | 538.1 / 492.3 | 30.2 / 28.9 | 37.5 / 38.7 | 16.4 / 24.2 |
| pipelines/json | 400 | 538.0 / 501.3 | 33.0 / 32.8 | 44.2 / 43.9 | 17.3 / 20.3 |
| pipelines/sarif | 400 | 527.2 / 500.6 | 48.8 / 45.7 | 55.5 / 54.0 | 30.2 / 38.9 |
| large-functions/quiet | 4000 | 185.2 / 168.1 | 20.4 / 19.6 | 53.0 / 52.9 | 41.2 / 43.3 |
| large-functions/json | 4000 | 223.0 / 208.0 | 70.0 / 66.3 | 90.3 / 89.7 | 78.5 / 80.8 |
| large-functions/sarif | 4000 | 329.2 / 305.9 | 171.9 / 157.9 | 188.0 / 188.8 | 180.6 / 176.1 |
| small-files/quiet | 2000 | 181.0 / 138.8 | 127.5 / 117.1 | 146.3 / 128.6 | 141.1 / 190.9 |
| small-files/json | 2000 | 194.0 / 155.0 | 169.7 / 134.9 | 155.3 / 155.1 | 209.1 / 216.8 |
| small-files/sarif | 2000 | 252.9 / 211.0 | 204.2 / 183.3 | 212.3 / 200.9 | 322.0 / 289.2 |
| heex/quiet | 4006 | 106.5 / 89.9 | 95.1 / 82.9 | 81.1 / 82.1 | 59.0 / 56.7 |
| heex/json | 4006 | 156.4 / 131.4 | 145.5 / 129.2 | 118.8 / 117.9 | 103.0 / 99.4 |
| heex/sarif | 4006 | 268.0 / 226.4 | 247.6 / 219.9 | 227.3 / 219.3 | 188.5 / 187.7 |

[Measurements in CSV](results/engine-comparison.csv) include time ranges,
median reductions and sampled memory for each pass. VM memory was sampled
every 5 ms on one additional scan per case. This may miss short peaks.
The baseline includes any existing snapshot. A smaller increase does not
imply a smaller total footprint. These numbers measure BEAM memory and
exclude the much larger temporary allocations used to hash complete
finding contracts afterwards. Across both passes, median sampled peaks
were 101.3 MiB on Base, 99.1 MiB on Legacy, 96.3 MiB on Next and 124.8 MiB
on Reuse. The snapshot is held in memory during the reuse measurements.

### Replay the saved contracts

On the same Elixir version and OTP major, the
[base reference](results/base-elixir-1.20.5-otp-29.json) checks both
historical hashes, normalized findings and rendered output. The
[Next reference](results/next-elixir-1.20.5-otp-29.json) also checks
versioned evidence. The fixture paths and original AST nodes are covered
by the tests. See [the reproduction guide](README.md) to collect new
references for another runtime.

```sh
export MIX_ENV=test
mix run --no-start bench/scan.exs --profile all --format all --runs 1 \
  --engine legacy --reference bench/results/base-elixir-1.20.5-otp-29.json
for engine in next reuse; do
  mix run --no-start bench/scan.exs --profile all --format all --runs 1 \
    --engine "$engine" --reference bench/results/next-elixir-1.20.5-otp-29.json
done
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
