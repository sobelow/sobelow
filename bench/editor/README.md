# Editor integration checks

[Enable diagnostics on save](../../EDITOR.md) in an application. The
commands below exercise the packaged integrations on generated projects.

## Which integration to use

**Start with the Mix compiler for teams that already use ElixirLS.**
Developers keep their current editor setup. The project opts in once
through `mix.exs`. Stock ElixirLS
[collects the warnings during compilation](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/apps/language_server/lib/language_server/build.ex#L197-L215)
and [combines them with other diagnostics](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/apps/language_server/lib/language_server/server.ex#L2175-L2274).
Its [renderer](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/apps/language_server/lib/language_server/diagnostics.ex#L324-L403)
does not translate custom Mix diagnostic details to cross-file links.
Sobelow puts the ordered trace on the warning and emits a selectable
information entry at each cross-file call. The host serializes builds and
decides when to replace or clear diagnostics. A slow scan adds build time.

**Choose `sobelow --lsp` for native evidence links or to avoid a project
build.** The escript uses LSP
[related information](https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/#diagnostic)
and owns its publications. Each folder has one
[worker](../../lib/sobelow/editor/workspace.ex) and at most one pending
scan. Every accepted change advances the generation. A superseded scan
can supply content-keyed inputs to the next generation, but cannot publish
a finding, warning or clear. A save during analysis can therefore wait for
two scans. Running a separate server alongside ElixirLS costs another VM.

## Correctness checks

- [Mix compiler tests](../../test/e2e/editor_compiler_test.exs) compare
  successive builds with fresh scans through partial coverage, recovery,
  rename and deletion. They check selection, skips, positions, redaction,
  mode changes, timeouts and release of the cache when the editor process
  stops. A two-child umbrella runs the Mix task with separate files,
  thresholds and snapshots.
- [Standalone tests](../../test/e2e/editor_test.exs) apply actual stdio
  publications to a client view and compare all URIs with fresh scans.
  They include unopened files, separate workspace folders, UTF-16 columns,
  multiple evidence paths, worker failure and removal during a scan. A
  controlled worker holds a scan through three saves and verifies that
  only the newest state is published. Another test deletes a caller during
  an incremental scan. [Protocol tests](../../test/editor_server_test.exs)
  exercise framing, registration, request errors and shutdown.
- The [driver](measure.py) launches the production escript and the
  [official ElixirLS release](https://github.com/elixir-lsp/elixir-ls/releases/tag/v0.31.1).
  It unpacks the Sobelow Hex archive as a path dependency of a disposable
  Mix project without preloading modules into the server. Smoke mode checks
  a normal production build, syntax errors alongside partial coverage,
  recovery, rename and a burst ending with a new finding in the controller
  and a clear in the helper.

Run from a Sobelow checkout with dependencies installed. The smoke
commands need Python 3.9 or later on Linux or macOS. The full ElixirLS
check downloads the pinned launcher, verifies its checksum and lets it
install its dependencies in a temporary directory. CI runs this check
on Elixir 1.20 and OTP 29.

```sh
MIX_ENV=test mix test test/e2e/editor_test.exs test/e2e/editor_compiler_test.exs test/editor_server_test.exs
MIX_ENV=prod mix escript.build
python3 bench/editor/measure.py --smoke
python3 bench/editor/measure.py --smoke --incremental
bash test/elixir_ls_smoke.sh
```

## Measurements

Both integrations produced the expected helper confidence and evidence
on all 240 saves per integration. For 1,002 files the median save took
495 ms with ElixirLS and 286 ms with the standalone server. At 5,002
files both took several seconds. ElixirLS save medians on that largest
input ranged from 2.1 to 4.3 seconds. Measure on your own project before
enabling the compiler for a large team.

| .ex files | Server | Initial ms | Save p50 ms | Save p95 ms | Before MiB | Peak MiB | Shutdown MiB |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | ElixirLS | 2,152.5 | 110.4 | 138.8 | 101.5 | 346.5 | 209.6 |
| 2 | standalone | 111.2 | 1.8 | 2.1 | 78.8 | 92.4 | 91.1 |
| 102 | ElixirLS | 1,683.1 | 158.2 | 207.9 | 107.5 | 367.5 | 231.0 |
| 102 | standalone | 205.2 | 42.6 | 50.5 | 80.7 | 156.1 | 149.0 |
| 1,002 | ElixirLS | 2,993.7 | 494.6 | 671.0 | 104.3 | 357.4 | 313.0 |
| 1,002 | standalone | 602.9 | 285.6 | 312.1 | 78.4 | 246.6 | 185.0 |
| 5,002 | ElixirLS | 48,863.5 | 3,225.2 | 5,657.9 | 106.8 | 987.3 | 738.2 |
| 5,002 | standalone | 2,972.4 | 2,627.6 | 3,979.5 | 78.6 | 582.9 | 364.5 |

Each cell is the median across [three trials](../results/editor.csv) on
an Apple M5 Max, macOS, Elixir 1.20.5 and OTP 29. Each trial starts a fresh
VM per integration and size. For the save columns we take the median and
nearest-rank 95th percentile of 20 saves within each trial, then the median
of the three results. Timings depend on hardware and concurrent load.
The two integrations ran sequentially on a shared machine. A difference
between medians includes the cost of the host build, scheduling and
other work in each server.

A generated controller calls a helper. Each additional source file defines
ten functions that process lists. Each save alternates the argument between
a literal and a request field. The client never opens the helper. It checks
the warning's location, rule and confidence and verifies the caller entry
in ElixirLS or the related information in the standalone server.

Initial time runs from `initialized` to the first matching helper diagnostic.
It includes the initial Mix build of the application and dependencies for
ElixirLS. It excludes server startup, download and dependency fetching.
ElixirLS runs with automatic builds enabled, Dialyzer disabled and dependencies
already fetched. Each save runs from sending `didSave` after the write to
decoding the expected helper publication over stdio. The client waits for
each update before the next edit. Editor rendering and overlapping saves
are excluded.

Memory is resident set size for the entire server process. The driver uses
`ps` after initialization before the project scan, `wait4` for peak RSS and
`ps` one second after the shutdown response, before `exit`. The standalone
client removes the folder and verifies the empty publication before
shutdown. Its worker has exited at the last sample. ElixirLS keeps the
project alive until exit, so that sample can still include the Mix compiler
snapshot. Both VMs can retain loaded code, atoms and allocator memory.

To reproduce, first build the production escript. Point `--elixir-ls` at
the unmodified release launcher, or omit it to run only the standalone
server. The driver creates and removes its own input projects.

```sh
for run in 1 2 3; do
  python3 bench/editor/measure.py --elixir-ls /absolute/path/to/language_server.sh
done
```

## Incremental scans and unsaved buffers

### Paired save measurements

Both servers produced the expected diagnostics on all 960 saves in
[three completed pairs](../results/incremental-editor.csv). Each cell
shows **median / 95th percentile in milliseconds**. We used the same
machine, inputs and timing method as above, with 20 saves per server,
size and mode in each trial. These are new measurements for both modes.
The CSV includes the initial build and memory samples for each run.

| .ex files | Server | Snapshot p50 / p95 | Incremental p50 / p95 |
| ---: | --- | ---: | ---: |
| 2 | standalone | 1.9 / 2.8 | 1.9 / 2.6 |
| 2 | ElixirLS | 126.9 / 143.2 | 111.0 / 119.3 |
| 102 | standalone | 35.2 / 40.0 | 15.4 / 16.5 |
| 102 | ElixirLS | 145.7 / 183.1 | 131.7 / 143.7 |
| 1,002 | standalone | 356.0 / 404.2 | 178.0 / 209.9 |
| 1,002 | ElixirLS | 629.8 / 983.3 | 422.8 / 502.3 |
| 5,002 | standalone | 1,941.7 / 2,495.2 | 816.8 / 924.2 |
| 5,002 | ElixirLS | 3,088.6 / 3,682.2 | 1,229.3 / 1,562.8 |

At 5,002 files, both integrations had faster median saves in all three
incremental trials. Median peak RSS rose from 584 to 660 MiB standalone
and from 891 to 940 MiB in ElixirLS. Results varied with host load. On
1,002 files the second ElixirLS trial went from 460 to 578 ms per save
at the median. On 102 files ElixirLS was slower with incremental analysis
in two trials. On two files the standalone medians were equal. Measure
both latency and memory on your project before changing the default.

### Reproducing the comparison

Run the following pair three times, reversing the order for the second
trial.

```sh
python3 -B bench/editor/measure.py --elixir-ls /absolute/path/to/language_server.sh
python3 -B bench/editor/measure.py --elixir-ls /absolute/path/to/language_server.sh --incremental
```

`--incremental` sets a 64 MiB cache budget and a 30-second scan deadline
in both clients. The standalone server receives these settings via
`initializationOptions`. The ElixirLS test sets the Mix project's
`:sobelow` options in the generated application. The deadline covers
Sobelow's scan. The host can spend additional time compiling and
publishing diagnostics.

**First-save timing matters in ElixirLS v0.31.1.** An early trial ended
when the server exited during the save loop. We reproduced the exit in
two of five sessions with 1,002 files. The server had published the
initial diagnostic and started [indexing workspace symbols](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/apps/language_server/lib/language_server/providers/workspace_symbols.ex#L355-L411).
Mix recompiled the edited module while the indexer was reading its
exports. The server logged `UndefinedFunctionError` for `module_info/1`.

Before the first edit, the driver queries `workspace/symbol` until the
controller appears. Initial module discovery on 5,002 files can exceed
the indexer's five-second query timeout. The client retries that specific
query timeout within the existing trial deadline. Other
errors still fail the run. This wait happens after the initial diagnostic
and before the first timed save. Later edits still follow each diagnostic
without a delay. Five new sessions on the stock server completed 250 saves
after waiting for the initial index. The table uses only complete trials
with the startup check. To repeat the five-session check, add
`--files 1002 --saves 50` to the incremental command above and run
it five times.

### Saved files and future buffer support

Both clients use the same
[diagnostic conversion](../../lib/sobelow/editor/diagnostics.ex).
Each warm scan reads the current project. In incremental mode the owner
passes the last complete cache to `Sobelow.scan/1`. The scanner validates
the [dependencies](../incremental/README.md) of unchanged files before
deciding which checks to run. An incomplete report or timeout resets the
cache. The standalone worker still discards superseded publications.

**Unsaved edits need a consistent source view.** This requires versioned
open, change and close tracking and a library input that overlays text,
additions and deletions on disk discovery. Parsing, snapshot digests,
template and config reads, and UTF-16 positions must use that same
revision. Discard results if any contributing buffer changes during
analysis, include supported document versions when publishing and return
to disk on close. A Mix compiler can only see what the host makes available
at build time.
