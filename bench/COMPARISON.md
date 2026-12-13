# Comparing the two engines

The default engine was faster than the frozen build in 41 of 42 generated
workload runs across two passes. The fallback was faster than the default
in 33 of those runs. Starting a separate process for a small project gives
a different picture. The default took 4 to 24 ms longer than the frozen
escript in the four small examples below. Both branch paths include
substantial changes to parsing and discovery.

[Reproduction commands](README.md) · [Engine and limitations](ENGINE.md) · [Extension and quality results](EVOLUTION.md) · [Migration guide](CUTOVER.md)

## What was compared

- **Base** is an independent build of `e1b5b89aeec1450c29b5530e3cbe9938dec4d395`.
- **Legacy** and **Next** use the scanner logic at
  `99cd06180f8c0e7c2ddbaab1cd0244322fc29af4`. They share the registry,
  rules, parser fixes and rendering code.
- **Reuse** is the same library call as Next, seeded with an unchanged
  caller-owned snapshot. Every call rediscovers inputs, checks bytes and
  repeats linking, analysis, suppression and policy decisions.

All inputs were repository fixtures or generated examples. No application
dependencies from those inputs were installed. No external project or
production input was part of this comparison.

## Historical fixtures

In a separate Elixir 1.20.5 / OTP 29 replay, we instrumented the
`ScanCase.scan_io/2` calls from the 304 end-to-end tests at `e1b5b89`.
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
| `basic` | 206.7 | 210.0 | 217.9 |
| `quality` | 188.8 | 190.8 | 212.6 |
| `all_rules` | 202.0 | 202.1 | 216.1 |
| `clean_controls` | 202.7 | 201.4 | 206.9 |

[Raw times](results/escript-comparison.csv) use `--no-config --private
--strict --no-router --format json --root test/fixtures/apps/NAME`.
The fallback adds `--engine legacy`. Both other invocations omit `--engine`.
Use the [frozen build instructions](README.md#compare-the-engines) for Base.

## Generated workloads

The [harness](support.exs) at `99cd061` ran in both checkouts on Apple Silicon with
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
| Legacy vs Base | 21/21 | -22.5% | 21/21 | -23.6% |
| Next vs Base | 21/21 | -14.3% | 20/21 | -18.4% |
| Next vs Legacy | 4/21 | +8.7% | 5/21 | +7.9% |
| Reuse vs Next | 15/21 | -15.7% | 15/21 | -13.8% |

The first quiet pipeline scan took 476 ms on Base, 26 ms on Legacy and
31 ms on Next. Both branch engines index pipe targets and share source
preparation. Next also computes evidence and policy for every format.
It was faster than Legacy on all three HEEx cases in both passes. Reuse
skipped parsing and took longer than Next for mixed, Phoenix, large-function
and small-file SARIF in both passes.

Each cell below shows the first and reverse pass medians in milliseconds.

| Workload | Findings | Base | Legacy | Next | Reuse |
| --- | ---: | ---: | ---: | ---: | ---: |
| mixed/quiet | 2000 | 77.4 / 80.3 | 43.4 / 45.1 | 58.8 / 55.6 | 48.9 / 50.0 |
| mixed/json | 2000 | 98.2 / 100.2 | 60.2 / 62.5 | 76.9 / 77.3 | 67.7 / 66.8 |
| mixed/sarif | 2000 | 143.0 / 146.1 | 110.2 / 111.0 | 122.6 / 117.1 | 151.8 / 154.5 |
| config/quiet | 200 | 82.0 / 81.4 | 71.0 / 72.0 | 75.9 / 73.3 | 56.4 / 59.2 |
| config/json | 200 | 82.4 / 83.0 | 71.8 / 73.8 | 78.1 / 94.5 | 60.0 / 55.6 |
| config/sarif | 200 | 87.8 / 92.2 | 85.0 / 88.8 | 87.8 / 83.8 | 63.7 / 67.7 |
| phoenix/quiet | 1296 | 29.4 / 30.2 | 18.0 / 18.5 | 25.8 / 24.8 | 21.8 / 21.4 |
| phoenix/json | 1296 | 44.2 / 44.4 | 34.3 / 33.9 | 39.4 / 38.2 | 37.3 / 40.9 |
| phoenix/sarif | 1296 | 90.9 / 93.0 | 80.5 / 81.6 | 86.5 / 84.6 | 98.4 / 98.6 |
| pipelines/quiet | 400 | 476.3 / 481.7 | 26.0 / 25.1 | 30.9 / 30.1 | 22.4 / 15.0 |
| pipelines/json | 400 | 489.5 / 488.1 | 30.5 / 31.5 | 48.0 / 36.2 | 26.6 / 25.6 |
| pipelines/sarif | 400 | 478.5 / 494.8 | 44.4 / 44.7 | 45.2 / 46.1 | 28.7 / 29.4 |
| large-functions/quiet | 4000 | 167.6 / 174.9 | 19.8 / 20.0 | 46.4 / 48.4 | 38.2 / 37.3 |
| large-functions/json | 4000 | 205.3 / 209.1 | 66.0 / 62.6 | 84.4 / 81.1 | 71.2 / 72.1 |
| large-functions/sarif | 4000 | 300.2 / 303.6 | 155.4 / 154.7 | 169.7 / 170.7 | 174.4 / 172.7 |
| small-files/quiet | 2000 | 131.8 / 130.5 | 123.1 / 116.8 | 115.6 / 126.1 | 156.7 / 111.3 |
| small-files/json | 2000 | 153.6 / 149.2 | 139.7 / 136.3 | 143.8 / 139.6 | 182.1 / 191.4 |
| small-files/sarif | 2000 | 204.2 / 199.4 | 186.3 / 193.2 | 192.8 / 182.3 | 242.1 / 187.6 |
| heex/quiet | 4006 | 86.1 / 89.9 | 83.0 / 84.5 | 72.8 / 71.2 | 45.9 / 45.4 |
| heex/json | 4006 | 130.7 / 129.8 | 124.5 / 123.6 | 106.8 / 106.0 | 88.4 / 87.3 |
| heex/sarif | 4006 | 227.0 / 224.3 | 214.5 / 217.1 | 201.0 / 208.1 | 176.0 / 168.9 |

[Measurements in CSV](results/engine-comparison.csv) include time ranges,
median reductions and sampled memory for each pass. VM memory was sampled
every 5 ms on one additional scan per case. This may miss short peaks.
The baseline includes any existing snapshot. A smaller increase does not
imply a smaller total footprint. These numbers measure BEAM memory and
exclude the much larger temporary allocations used to hash complete
finding contracts afterwards. Across both passes, median sampled peaks
were 101.4 MiB on Base, 94.4 MiB on Legacy, 97.4 MiB on Next and 123.8 MiB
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
