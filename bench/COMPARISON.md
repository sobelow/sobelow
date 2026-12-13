# Comparing the two engines

Keep `legacy` as the default during review. The experimental path provides
independent requests, reviewable evidence, coverage and a separate CI
decision. Shared fixes account for much of the speed difference from the
original. These fixtures cannot tell us how often new findings will be useful
to maintainers.

[Reproduction commands](README.md) · [Engine and limitations](ENGINE.md) · [Extension and quality results](EVOLUTION.md)

This page preserves the earlier measurements at the revisions below.
The later comparison measures rule authoring, confidence, trace quality
and review continuity independently of execution time.

## What was compared

- **Base** is an independent build of `e1b5b89aeec1450c29b5530e3cbe9938dec4d395`.
- **Legacy** and **Next** use the scanner logic at
  `6f8791c18378a55835982a32f1f39dcffef2be36`. They share the registry,
  rules, parser fixes and rendering code.
- **Reuse** is the same library call as Next, seeded with an unchanged
  caller-owned snapshot. Every call rediscovers inputs, checks bytes and
  repeats linking, analysis, suppression and policy decisions.

All inputs were repository fixtures or generated examples. No application
dependencies from those inputs were installed. No external project or
production input was part of this comparison.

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
locations and primary hashes across the seven checked-in applications
and the extra dependency case. The two all-rules cases gained traces on
Next. The [rule tests](../test/e2e/rule_migration_test.exs) also compare
both historical hashes and select each rule independently.

A separate copy of `basic` had one extra syntactically broken file. In
non-strict mode both engines returned 10 findings and exited 0, and the
comparison returned 2 for partial coverage. With `--strict`, both commands
exited 2. The base emitted no JSON. Next still returned 10 findings and a
parse diagnostic. The comparison marked the reference unavailable.

## Generated workloads

The [harness](support.exs) at `87785c7` ran in both checkouts on Apple Silicon with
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
| Legacy vs Base | 20/21 | -40.1% | 19/21 | -38.2% |
| Next vs Base | 20/21 | -25.7% | 21/21 | -26.7% |
| Next vs Legacy | 4/21 | +5.6% | 3/21 | +8.0% |
| Reuse vs Next | 17/21 | -16.2% | 17/21 | -15.2% |

In both passes Legacy was fastest on the quiet pipeline and large-function
cases among the three fresh paths. For example, the first pipeline run
took 474 ms on Base, 22 ms on Legacy and 29 ms on Next. The shared work
includes indexing pipe targets and avoiding repeated source preparation.
Crediting that speedup to the experimental engine alone would overstate
its benefit. Next was faster than Legacy on all three HEEx cases in both
passes. Reuse cost time on Phoenix and small-file JSON and SARIF in both
passes, even though it skipped parsing.

Each cell below shows the first and reverse pass medians in milliseconds.

| Workload | Findings | Base | Legacy | Next | Reuse |
| --- | ---: | ---: | ---: | ---: | ---: |
| mixed/quiet | 2000 | 79.4 / 79.6 | 33.4 / 33.2 | 41.4 / 42.5 | 39.9 / 39.7 |
| mixed/json | 2000 | 93.4 / 95.5 | 53.4 / 52.2 | 60.7 / 60.3 | 56.5 / 56.4 |
| mixed/sarif | 2000 | 141.9 / 146.0 | 101.6 / 99.6 | 107.2 / 107.5 | 98.2 / 100.4 |
| config/quiet | 200 | 80.9 / 80.5 | 70.8 / 70.7 | 72.1 / 73.6 | 54.0 / 57.2 |
| config/json | 200 | 80.4 / 83.2 | 72.8 / 73.3 | 74.1 / 73.6 | 54.6 / 54.6 |
| config/sarif | 200 | 87.1 / 88.3 | 81.9 / 82.1 | 80.3 / 83.0 | 60.9 / 63.4 |
| phoenix/quiet | 1296 | 29.8 / 29.5 | 15.7 / 15.8 | 22.3 / 21.6 | 18.7 / 18.2 |
| phoenix/json | 1296 | 44.8 / 44.5 | 31.7 / 31.7 | 34.6 / 34.8 | 37.6 / 37.6 |
| phoenix/sarif | 1296 | 89.3 / 91.4 | 78.9 / 78.4 | 89.8 / 80.2 | 92.6 / 95.6 |
| pipelines/quiet | 400 | 474.2 / 474.6 | 22.4 / 22.0 | 28.9 / 26.6 | 11.4 / 11.4 |
| pipelines/json | 400 | 478.7 / 475.9 | 27.5 / 27.1 | 32.1 / 31.0 | 14.7 / 23.4 |
| pipelines/sarif | 400 | 485.1 / 486.3 | 40.7 / 39.7 | 41.2 / 41.1 | 26.4 / 27.4 |
| large-functions/quiet | 4000 | 157.8 / 154.1 | 19.1 / 18.0 | 35.6 / 34.0 | 29.3 / 28.8 |
| large-functions/json | 4000 | 201.5 / 198.1 | 61.6 / 62.0 | 76.2 / 74.6 | 64.1 / 64.0 |
| large-functions/sarif | 4000 | 324.0 / 305.9 | 153.4 / 153.7 | 166.1 / 167.2 | 148.6 / 162.6 |
| small-files/quiet | 2000 | 138.5 / 140.5 | 70.7 / 70.7 | 73.8 / 76.5 | 71.6 / 72.6 |
| small-files/json | 2000 | 156.1 / 155.2 | 93.6 / 95.9 | 94.9 / 96.3 | 108.5 / 140.7 |
| small-files/sarif | 2000 | 198.0 / 198.8 | 144.9 / 146.8 | 147.1 / 154.3 | 162.2 / 207.5 |
| heex/quiet | 4006 | 84.3 / 84.8 | 87.1 / 88.3 | 67.1 / 67.3 | 40.9 / 41.1 |
| heex/json | 4006 | 127.8 / 127.2 | 127.5 / 127.3 | 105.7 / 105.3 | 81.0 / 79.6 |
| heex/sarif | 4006 | 220.1 / 223.1 | 216.7 / 216.5 | 200.6 / 193.8 | 164.3 / 163.6 |

[Measurements in CSV](results/engine-comparison.csv) include time ranges,
median reductions and sampled memory for each pass. VM memory was sampled
every 5 ms on one additional scan per case. This may miss short peaks.
The baseline includes any existing snapshot. A smaller increase does not
imply a smaller total footprint. These numbers measure BEAM memory and
exclude the much larger temporary allocations used to hash complete
finding contracts afterwards.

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

### Before changing defaults

Keep shared fixes independently reviewable. Review every missing result,
confidence or exit change, fingerprint churn and new suppression on a
broader labeled corpus. Measure how often a reported path helps a reviewer
make the correct decision. Include projects with reviewed skips and
mixed-validity inputs. Measure fresh CLI startup separately from repeated
in-process calls. Try snapshots on edit sequences as well as unchanged
files. A speedup on unchanged inputs alone cannot justify enabling them
by default.
