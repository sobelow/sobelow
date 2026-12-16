# Scanner performance

Run these commands from the root of a trusted Sobelow checkout after
`mix deps.get`. For correctness comparisons and the frozen base build,
see the [compatibility checks](../../tools/compatibility/README.md#compare-scanner-builds).

## Compare peak process memory

[The source memory benchmark](source_memory.py) runs two trusted production
escripts against the same temporary, generated files. Build each revision
with `MIX_ENV=prod mix escript.build`. Use Python 3.9 or newer on Linux or
macOS and pass the reference build first.

```sh
python3 bench/scanner/source_memory.py /path/to/reference/sobelow ./sobelow --runs 3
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
MIX_ENV=test mix run --no-start bench/scanner/scan.exs

# All workloads and output formats. Memory sampling runs separately.
MIX_ENV=test mix run --no-start bench/scanner/scan.exs --profile all --format all --memory

# Capture a reviewable reference before editing the analyzer.
MIX_ENV=test mix run --no-start bench/scanner/scan.exs --profile all --format all --save-reference /tmp/scan-contracts.json --out /tmp/before.json

# Reject any changed findings or rendered output after editing.
MIX_ENV=test mix run --no-start bench/scanner/scan.exs --profile all --format all --reference /tmp/scan-contracts.json --out /tmp/after.json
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

The benchmark uses `Sobelow.scan/1` and `Sobelow.Report.render/3` directly.
Use `--reuse` to repeat scans with an immutable snapshot. Both modes require
complete coverage and hash JSON v2 evidence outside the timed region. Compare
reused scans against a fresh capture on the same runtime.

```sh
work=$(mktemp -d)
MIX_ENV=test mix run --no-start bench/scanner/scan.exs --profile all --format all \
  --save-reference "$work/reference.json" --out "$work/fresh.json"
MIX_ENV=test mix run --no-start bench/scanner/scan.exs --profile all --format all \
  --reuse --reference "$work/reference.json" --out "$work/reuse.json"
```

The [recorded reference](../results/next-elixir-1.20.5-otp-29.json) comes
from the default scanner at `075df40` (v0.20.0), using this harness for
all profiles and formats on Elixir 1.20.5 and OTP 29. The release updated
the version and report fields. All 21 finding counts and finding digests
still match the earlier capture. Use this file with `--reference` on
that runtime to check the removal of the fallback.

Avoid concurrent jobs during timing. Hashing full ASTs for the large-functions
workload can use substantially more memory than the timed scan.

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

See the [archived benchmark results](https://github.com/sobelow/sobelow/blob/075df40d543126ccd01ff7cf50269f4fa9d19bca/bench/scanner/README.md)
for timings and raw captures from the two-engine build.
