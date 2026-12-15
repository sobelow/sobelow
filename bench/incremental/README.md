# Reusing function checks after a small edit

[Issue #98](https://github.com/sobelow/sobelow/issues/98) asks how much
work can be skipped without losing changes to evidence in other files.
The [prototype](scan.exs) runs from a checkout. The CLI, editor and
`Sobelow.scan/1` continue to use the existing analysis path.

**Keep using ordinary snapshots for repeated scans.** The prototype
reduced the median time for an edit in all five workloads. Among the
1,002-file projects the largest gain over snapshots came with the
project-wide decoder check (30%). The controller workload improved only
4% at the median and had a slower 95th percentile. Measure linking
separately before considering a persistent dependency graph or enabling
this cache in an editor.

## Measurements

All 160 edited requests per mode agreed with the fresh scan. Times are
median / 95th percentile milliseconds per request, excluding the initial
scan. The final column counts rule invocations per edit with an ordinary
snapshot and with the prototype.

| Workload | Fresh | Snapshot | Prototype | Checks executed |
| --- | ---: | ---: | ---: | ---: |
| 1,002 files with pipelines | 1,173 / 1,351 | 940 / 1,120 | 837 / 979 | 775,071 → 71 |
| 1,002 files with controllers | 2,355 / 2,645 | 2,319 / 2,568 | 2,228 / 4,156 | 775,071 → 71 |
| 1,002 files with project check | 3,186 / 3,648 | 3,371 / 4,113 | 2,367 / 2,578 | 775,102 → 102 |
| 24 files across two apps | 41 / 46 | 32 / 37 | 21 / 25 | 15,650 → 88 |
| 102 files, four concurrent readers | 443 / 534 | 306 / 375 | 206 / 305 | 77,571 → 71 |

For each large project the prototype still read 1,003 files including
`mix.exs`, parsed one edited source and rechecked the caller and the
unchanged store. It reused 775,000 function checks. Those counts exclude
the work of rebuilding links and walking the project for a single rule.
The [CSV](../results/incremental.csv) records initial latency, reads,
parses, checks and the number of unchanged files whose linked inputs
changed (`changed`).

Memory figures are peak / final resident set size in MiB. The final
column gives the size of the retained generation for each cache in MiB.

| Workload | Fresh | Snapshot | Prototype | Snapshot → prototype cache |
| --- | ---: | ---: | ---: | ---: |
| Pipelines | 347 / 240 | 420 / 362 | 385 / 305 | 18.05 → 18.22 |
| Controllers | 433 / 295 | 539 / 318 | 494 / 263 | 12.13 → 12.30 |
| Project check | 1,013 / 751 | 1,095 / 762 | 994 / 687 | 20.97 → 21.14 |
| Two apps | 184 / 181 | 156 / 152 | 133 / 129 | 0.34 → 0.34 |
| Four readers | 284 / 186 | 265 / 208 | 232 / 222 | 1.65 → 1.67 |

One run per mode and workload on a shared Apple M5 Max, macOS, Elixir
1.20.5 and OTP 29. Each run made 20 edits. The concurrent run made 80
timed requests. Timings cover the scan call inside each reader, excluding
file writes, task startup and comparison. The 95th percentile uses nearest
rank. The driver measures peak RSS with `wait4` and samples final RSS with
`ps` after collecting the coordinator's heap while retaining the last cache.
These workloads produce few findings. The cache can grow more when many
files have findings with large source terms. Timing and RSS vary with
concurrent load and garbage collection.

## How the prototype finds affected files

A controller passes a request field to `Store.read/1`. Replacing that field
with a constant leaves the helper's source and both historical fingerprints
unchanged. Its request path disappears, its reported confidence drops
from high to low and an existing review can reopen. A cache keyed only
by the helper's bytes would miss all three changes.

1. Rediscover and read every selected input. Use the ordinary
   [snapshot](../ENGINE.md#repeated-scans) to reuse successful preparation
   work. Rebuild the definition index, argument flows and LiveView links.
2. For each file compare its source SHA-256 and a digest of the **current
   inputs from other definitions** with the previous generation. These
   inputs include the full argument maps, literal and URL-only observations,
   locations, paths and inline render assignments. A change can reach an
   untouched file through a helper that has no finding of its own. Losing
   a path matters as much as gaining one.
3. Run the built-in function checks for misses. Merge hits in discovery
   order, including files with zero findings. Keep results before skip-file
   matching, duplicate numbering, baseline reviews and exit policy. The
   current request still runs configuration, dependency, template, pipeline
   and project-wide checks. The project phase sees **all** selected files.
4. Return one replacement generation only for a complete report. Omit
   deleted files and projects. Discard the entire generation when the
   snapshot schema changes. A cache can contain source and literal values.
   Keep it in memory with a trusted caller using the same scanner build.

This tracks dependencies by their effect on the inputs to each file's
checks. It still pays for linking each time. It requires no second call
resolver or persistent graph of potential callees. A new definition can
resolve a previously missing call or make an existing call ambiguous.
The normal linker handles both cases before the cache lookup.

The project key covers the root as supplied and expanded, application,
skip mode and selected function rules. For render-aware rules it also
covers the entire linked template index. Adding a higher-priority template
can invalidate a former miss. A changed index therefore costs a full
function pass in that project with the default rules. A preparation error
or analysis limit also runs the full pass. Rule packs can read arbitrary
external state, so requests with packs only use ordinary snapshots.

## Running the experiment

Use a trusted Sobelow checkout on macOS or Linux with Python 3.9+.

```sh
mix deps.get
MIX_ENV=test mix test test/e2e/incremental_test.exs test/e2e/snapshot_test.exs
MIX_ENV=prod mix compile
python3 -B bench/incremental.py --files 4 --edits 3
python3 -B bench/incremental.py
```

The [driver](../incremental.py) uses the three
[source memory workloads](../source_memory.py). Each large project has
1,000 generated modules with 25 functions each, a controller and a store.
The project workload adds a decoder that activates the project-wide pass.
The umbrella has two children with identical module names. Only the first
child's caller changes. In the concurrent workload four readers fork from
one immutable generation with alternating display thresholds. The first
reader supplies the next generation. Each batch finishes before the next
write.

The initial request uses a request field. Each edit alternates a literal
and that field. Each mode starts a separate production VM at the same
temporary path. The [runner](measure.exs) requires complete coverage. The
driver checks the grades and exit decision against the edit and compares a
deterministic digest of every report field except statistics and snapshot
with the corresponding fresh request. The number of source reads and
the sum of executed and reused checks must also match.

The [regression tests](../../test/e2e/incremental_test.exs) compare the
reports directly and as JSON v2 after each edit. They also cover same-size
edits with preserved mtime, a helper returning a different value, ambiguous
default arities, exclusions, deletion and restoration, LiveView and template
changes, rules, inline and historical skips, baseline expiry, strictness,
failed scans, eviction and cancellation.

## Limits and publication

Load `bench/incremental/scan.exs` from a checkout in `iex -S mix`.

```elixir
Code.require_file("bench/incremental/scan.exs")
alias Sobelow.Benchmark.Incremental
opts = [root: "test/fixtures/apps/basic", router: :none, strict: true]
limits = [max_cache_bytes: 64 * 1024 * 1024, timeout_ms: 10_000]
{:ok, first, cache} = Incremental.scan(opts, nil, limits)
{:ok, second, _next} = Incremental.scan(opts, cache, limits)
true = first.findings == second.findings
Map.take(second.stats, [:checks_run, :checks_reused, :cache_bytes, :evictions])
```

Both limits default to `:infinity`. The prototype manages the snapshot
itself. Pass ordinary scan options without `:snapshot`.

| Condition | Caller observes |
| --- | --- |
| Complete within budget | `{:ok, report, next}` with an opaque replacement generation |
| Replacement exceeds `max_cache_bytes` | `{:ok, report, nil}`, `stats.evictions == 1`. The next request starts cold. |
| Partial, empty or failed coverage | `{:ok, report, nil}`. Inspect `status`, `diagnostics` and `exit_status` even when non-strict policy allows a pass. |
| Invalid request or baseline | `{:error, %Sobelow.ScanError{}}` |
| Wait exceeds `timeout_ms` | `{:error, %{status: :failed, exit_status: 2, reason: :timeout_ms, value: ms}}` |
| Caller discards a task | The same failure with `reason: :cancelled` and `value: nil` |

A finite timeout runs the scan in a task and bounds the wait for its
result. Starting the task, copying inputs and stopping it can add time.
For explicit cancellation start `Task.async(fn -> Incremental.scan(opts, cache) end)`
and call `Incremental.cancel(task)` from its owner. Cancellation discards
even a result that won the race to the mailbox. Neither interruption
returns a report or replacement state.

The caller owns publication. Use a stable input tree for each request, or
advance a revision on every change and discard superseded tasks before
publishing. A directory read across many files cannot guarantee an atomic
view of concurrent writes. On any error mark the current revision unavailable.
Never substitute an earlier report. The last successful cache can still be
used as input because the next scan validates the contents again.

The cache budget uses `:erlang.external_size/1` for the combined snapshot
and function results. It limits what the caller retains from this request.
Both generations can coexist during a scan. Code, atoms, worker heaps, ETS,
allocator memory and concurrent callers also contribute to RSS. Bound
requests in the host and use a disposable VM with an external memory limit
when a hard ceiling is needed.

## Application boundaries

The workspace scans the shared root and each child separately. With identical
`Store.read/1` definitions in children A and B, a caller edit in A changes
only A's evidence. Removing A's helper must never redirect its caller to B
merely because that name is now unique.

A cross-application experiment would need a trusted manifest for a specific
build environment and target. It would identify each application's source
roots and revision, directed dependency edges (including optional and path
dependencies active in that build), and ownership of visible modules.
A change to a provider or to those edges would invalidate its consumers
transitively. Changed callers can also affect evidence in providers. Test
both directions against a fresh scan of the same declared graph. Missing,
conflicting or stale ownership should keep the applications isolated and
report the gap if cross-application coverage was requested. The scanner
does not execute Mix files to infer that graph.
