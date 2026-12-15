# Incremental scans after a small edit

[Issue #98](https://github.com/sobelow/sobelow/issues/98) asks whether a
persistent scanner can skip work and still catch changes in other files.
A controller can replace a request field with a constant while the helper
it calls stays byte-for-byte identical. The helper loses a request path.
Its confidence can drop and a review can reopen even though both historical
fingerprints stay the same.

Use [`Sobelow.scan/1`](../../lib/sobelow.ex) for all three modes. A fresh
scan is the default. A [snapshot](../ENGINE.md#repeated-scans) reuses
successful file-local preparation. Incremental mode also checks which
earlier observations and function results are still valid.

```elixir
opts = [root: ".", router: :none, max_cache_bytes: 64 * 1024 * 1024, timeout_ms: 10_000]
{:ok, first} = Sobelow.scan([incremental: true] ++ opts)
{:ok, next} = Sobelow.scan([incremental: first.incremental || true] ++ opts)
Map.take(next.stats, [:flow_files_reused, :checks_reused, :files_checked, :cache_bytes])
```

Keep one cache per root with the trusted library caller. Both
[editor integrations](../../EDITOR.md#configure-the-scan) offer the same
opt-in settings. One-shot CLI commands continue to start fresh.

## What happens on an edit

1. Rediscover and hash current inputs, even when size and modification time
   match. Select each application's files independently. Reuse local artifacts
   only for matching root, path, skip mode and content. The cache version
   includes the schema, Sobelow, Elixir and OTP versions and a digest of
   the scanner implementation. Changing the version forces a cold scan.
   Incremental discovery uses [local file metadata reads](https://www.erlang.org/docs/24/man/file.html#read_file_info-2)
   in parallel for large directories. It checks the file type again before
   reading the contents.
2. Rebuild the [definition index](../../lib/sobelow/parse/flow/index.ex)
   from selected definitions, including default arities. Each entry file
   records all signatures the evaluator looked up, including those reached
   through other helpers. A missing definition, an ambiguous definition
   and a particular resolved body with its scope are distinct results.
   Check every recorded lookup against the current index. A new local
   definition can shadow an import or resolve a previous miss.
3. Reevaluate changed entry files and those whose lookups changed. Replay
   each current file's [contribution](../../lib/sobelow/incremental/flows.ex)
   in fresh-scan order. Removing a caller removes its observations. A
   surviving second path can become the first path. URL-only paths, private
   arguments observed as literals, and LiveView assignments participate.
4. Compare the [function inputs](../../lib/sobelow/incremental.ex) for each
   file, including source digest, app name, selected checks, argument
   evidence and inline render assignments. For render checks, compare the
   current templates at **all** paths requested last time, including absent
   candidates. A higher-priority template can appear without invalidating
   unrelated controllers.
5. Check misses in parallel and restore discovery order. Reuse results
   before skip-file matching, occurrence numbering and reviews. Run
   external template, configuration, dependency, pipeline and project checks
   on current inputs. The project decoder pass can reuse local declarations
   and packed bodies. It always rebuilds its index and traverses callers.
   [Rule packs](../../RULE_PACKS.md) can consult external state, so a request
   with packs uses only file-local preparation.
6. Apply current suppressions, review expiry, thresholds and exit policy.
   Keep only this generation's used entries. Deleted files and applications
   leave the cache. Unreliable discovery or flow analysis falls back to
   running function checks. Partial, failed and empty scans return no
   incremental cache.

## Limits and publication

The [library guide](../../usage-rules.md#repeated-library-scans) covers
request options, examples and error handling. Both limits default to
`:infinity` and must be supplied on each call that needs them.

| Situation | Observable outcome |
| --- | --- |
| Cache exceeds `max_cache_bytes` | Evict entries in [stable priority order](../../lib/sobelow/incremental/budget.ex). Recompute missing work on demand. Coverage is unaffected. |
| No entry fits | `report.incremental == nil`, `report.stats.cache_bytes == 0` |
| Incomplete input or analysis limit | Current diagnostics and coverage, no incremental cache. Strict partial coverage has exit status 2. |
| Deadline expires | `{:error, %Sobelow.ScanError{reason: :timeout_ms, value: ms, exit_status: 2}}` |
| Owner calls `Sobelow.cancel(task)` | `{:error, %Sobelow.ScanError{reason: :cancelled, exit_status: 2}}`, including a raced completion |

The byte budget uses `:erlang.external_size/1` for **the entire returned
cache**. It excludes concurrent calls, older generations held by the caller,
working memory, atoms, worker heaps, ETS and VM allocator overhead. Keep
caches in memory. They can contain source and literals. A finite timeout
runs analysis in a linked task. Transferring data and stopping workers
can add latency. Use an isolated VM with host-enforced resource limits
for a hard process memory ceiling.

A completed report describes the files read during that request. The
filesystem can change during a scan. Hosts must track the latest revision
and discard superseded results. The [standalone worker](../../lib/sobelow/editor/workspace.ex)
does this for saved files. On failure, publish the coverage warning and
retry. An older good cache is a valid input to the retry. Never substitute
its prior report for current diagnostics.

## Running the checks

From a trusted checkout with dependencies installed, run the following
commands. The drivers create disposable projects and do not accept an
existing source tree for editing.

```sh
MIX_ENV=test mix test test/e2e/incremental_test.exs test/e2e/snapshot_test.exs
MIX_ENV=prod mix compile
elixir -pa _build/prod/lib/jason/ebin -pa _build/prod/lib/sobelow/ebin bench/incremental/edits.exs 98 2500
elixir -pa _build/prod/lib/jason/ebin -pa _build/prod/lib/sobelow/ebin bench/incremental/edits.exs 104 2500
elixir -pa _build/prod/lib/jason/ebin -pa _build/prod/lib/sobelow/ebin bench/incremental/retention.exs 3000
python3 -B bench/incremental.py --runs 3
```

- [ExUnit](../../test/e2e/incremental_test.exs) compares fresh, snapshot
  and incremental reports. Cases include caller-only edits, evidence order,
  imports, duplicate definitions, declaration defaults, templates, review
  expiry, cancellation, rule failures, workspace boundaries and concurrent
  readers. CI also runs a short differential replay on every supported runtime.
- [Seeded edits](edits.exs) take a seed and a count **per project shape**.
  Each step compares all report fields except caches and statistics,
  rendered JSON v2 and the sum of executed and reused checks. It also
  verifies cache bytes and failure behavior. Seeds 98 and 104 matched on
  all 10,000 edits across a single project and a two-child umbrella,
  including 724 partial reports. With randomized budgets the two runs
  reused 469,840 function checks and evicted 116,129 entries.
- [Retention](retention.exs) renames a caller on every edit and alternates
  request and literal inputs. It keeps 18 files and a fixed vocabulary
  of Elixir identifiers. Every 100 edits it collects the owner's heap and
  samples the live cache, owner, VM binary memory, RSS and atom count.
  The [3,000-edit run](../results/incremental-retention.csv) held the
  same 78,500-byte cache and 143,168-byte owner process at all 30 warm
  samples. RSS varies. New Elixir identifiers can still intern new atoms
  for the VM's lifetime.
- The [latency driver](../incremental.py) needs Python 3.9 or newer on
  Linux or macOS. Use `--files 4 --edits 3` for a quick comparison.
  It runs [separate VMs](measure.exs) for fresh, snapshot and incremental
  scans. Each edit must match the fresh report digest, coverage, grades,
  read count, total check count and exit decision.

## Measurements

The [generated projects](../source_memory.py) start with a controller and
a helper. Each additional module defines 25 functions. The project check
adds a decoder to the helper. Each edit changes one argument in the
controller between a request field and a constant. In the umbrella it
changes only the first application. In the concurrent run four callers
share the same input cache and alternate display thresholds. The driver
waits for all four replies and keeps one successor.

Each trial rotates the order of three separate VMs. Timing covers
`Sobelow.scan/1` inside each caller, excluding file writes, startup and
report comparisons. The driver measures linking separately with BEAM
call-time tracing on `Sobelow.Parse.Flow.attach/2`. This includes building
the current definition index, evaluating or replaying paths and updating
LiveView assignments. The benchmark uses the default unlimited cache
and deadline. For the bounded editor configuration, see the
[editor measurements](../editor/README.md#incremental-scans-and-unsaved-buffers).

## Application boundaries

The workspace scans the shared root and each child separately. With identical
`Store.read/1` definitions in children A and B, a caller edit in A changes
only A's evidence. Removing A's helper must never redirect its caller to B
merely because that name is now unique.

Cross-application resolution would need a trusted manifest for a specific
build environment and target. It would identify each application's source
roots and revision, directed dependency edges (including active optional and
path dependencies), and ownership of visible modules. A provider or edge
change would invalidate consumers transitively. Changed callers can also
affect evidence in providers. Test both directions against a fresh scan of
the same declared graph. Missing, conflicting or stale ownership should
keep the applications isolated and report the gap if cross-application
coverage was requested. Sobelow does not execute Mix files to infer that graph.
