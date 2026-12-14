# Sobelow diagnostics on save

**Pursue a standalone language server for saved files.** Both prototypes
updated an unopened helper after a controller edit. Only the standalone
server let the editor navigate from the helper to the caller. It can run
beside ElixirLS and scan without building the application. This experiment
lives in the source checkout and adds no dependency or command to the Hex
package.

## Try it

Build once in a trusted Sobelow checkout. Use the same Elixir and OTP
versions to launch the server.

```sh
MIX_ENV=prod mix deps.get --only prod
MIX_ENV=prod mix compile
```

Set the client's stdio command to `elixir /absolute/path/to/sobelow/bench/editor/server.exs`.
Use a local Mix project directory as the workspace folder. The server
expects a language server client on stdin. It starts a scan on
`initialized`, then on `textDocument/didSave`. It accepts create, rename,
delete and watched-file notifications. Clients without file watching pick
up external changes on the next save.

In Neovim 0.13.0, the following configuration adds a `:SobelowPath`
command. Use it on a finding to select a step and open its source.

```lua
vim.lsp.config("sobelow", {
  cmd = { "elixir", "/absolute/path/to/sobelow/bench/editor/server.exs" },
  filetypes = { "elixir", "eelixir", "heex" },
  root_markers = { "mix.exs" },
})
vim.lsp.enable("sobelow")

vim.api.nvim_create_user_command("SobelowPath", function()
  local steps = {}
  for _, d in ipairs(vim.diagnostic.get(0, { lnum = vim.fn.line(".") - 1 })) do
    if d.source == "Sobelow" then
      vim.list_extend(steps, vim.tbl_get(d, "user_data", "lsp", "relatedInformation") or {})
    end
  end
  if #steps == 0 then return vim.notify("No Sobelow path on this line") end
  vim.ui.select(steps, {
    prompt = "Follow Sobelow evidence",
    format_item = function(step)
      local file = vim.fn.fnamemodify(vim.uri_to_fname(step.location.uri), ":.")
      return ("%s (%s:%d)"):format(step.message, file, step.location.range.start.line + 1)
    end,
  }, function(step)
    if step then vim.lsp.util.show_document(step.location, "utf-16", { focus = true }) end
  end)
end, {})
```

Try a copy of the [quality fixture](../../test/fixtures/apps/quality).
Its files are inert parser inputs. Open `lib/page_controller.ex` and look
for `SBLW019` in `lib/store.ex` at line 5. Change
`Store.read(params["path"])` in the controller to `Store.read("guide.txt")`
and save. The helper's finding drops from high to low confidence and its
path disappears. Undo the edit and save to restore the path. Replacing
`File.read(path)` with `path` in the helper clears that finding.

## What the client receives

- Each [publication](https://microsoft.github.io/language-server-protocol/specifications/lsp/3.17/specification/#textDocument_publishDiagnostics)
  replaces one file's diagnostics. The server compares **all** files, including
  unopened ones, and sends an empty array for every previously reported URI
  that no longer has diagnostics. A change to related locations alone counts.
- Findings carry a rule ID, name, confidence and zero-based UTF-16 position.
  All use warning severity. Confidence describes evidence, independently of
  impact. Clients advertising `publishDiagnostics.relatedInformation` get
  the ordered steps of every available path. Multiple paths are numbered.
- A `coverage` warning marks an unparseable or unreadable input, analysis
  failure or limit. Usable findings remain visible on partial scans. Empty
  projects and scan errors get a warning on `mix.exs`. Missing structured
  positions fall back to the beginning of the line or file. Recovery clears
  obsolete warnings with the same replacement logic as findings.

Each [workspace](workspace.ex) has one worker and at most one pending scan.
Every accepted change advances the generation. A superseded scan can
supply content-keyed artifacts to the latest generation, but it cannot
publish a finding, warning or clear. Only the worker holds the snapshot.
Closing a buffer leaves the project active. Removing the folder or shutting
down stops the worker even mid-scan and clears the published URIs. Process
exit or EOF also drops the in-memory state.

Use separate, non-overlapping local POSIX folders. For a conventional
umbrella, open its root and set `initializationOptions.workspace` to
`true`. Each folder uses the same setting. The server uses library defaults
and `router: :none` to silence the missing-router warning. It reads no
`.sobelow-conf`, skips or baseline, executes no application code and writes
no scan data. Use trusted projects. Parsing interns atoms for the life of
the VM. Paths, names and evidence labels go to the editor. Source text,
raw exceptions and snapshots stay out of protocol messages.

The [end-to-end tests](../../test/e2e/editor_test.exs) apply the actual
stdio publications to a client view and compare it with a fresh scan after
each change. A separate test holds a scan before publication, submits three
saves and releases the scan. It checks that only the final result appears,
that unchanged inputs get cache hits and that closing during a later scan
terminates the snapshot owner.

## Comparison with ElixirLS

[The comparison compiler](compiler.exs) runs before the standard compilers
in a generated project. It returns [Mix compiler diagnostics](https://hexdocs.pm/mix/Mix.Task.Compiler.html)
with Sobelow's paths in `details`. It uses one in-memory agent per benchmark
VM. The benchmark runs a stock ElixirLS v0.31.1 checkout with automatic
builds enabled, dependency fetching and Dialyzer disabled.

ElixirLS [collects the diagnostics during a build](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/apps/language_server/lib/language_server/build.ex#L197-L215)
and [merges them with other providers](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/apps/language_server/lib/language_server/server.ex#L2175-L2274).
This reuses an existing editor connection. It also requires project build
integration. In this run the client received the helper's rule, position
and changed confidence, with an empty related-information list.
[The renderer](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/apps/language_server/lib/language_server/diagnostics.ex#L324-L403)
recognizes specific compiler details. Forwarding arbitrary cross-file paths
would require an ElixirLS change or another client integration. An independent
server owns its publications and can use the same protocol in other editors.
Running it alongside ElixirLS costs a second VM.

## Measurements

On 1,002 generated source files, the standalone server delivered the
changed helper diagnostic in about 195 ms at the median. At 5,002 files
that grew to about a second. Scan on save looks useful on smaller projects.
A full scan on each keystroke would quickly fall behind.

Each cell is the median across [three runs](../results/editor.csv) on an
Apple M5 Max, macOS, Elixir 1.20.5 and OTP 29. Each run started a fresh
VM per integration and size. For the save columns we first took the
median and nearest-rank 95th percentile of 20 saves within each run.
Both integrations returned the expected confidence on all 240 saves each. Only the standalone server returned a related caller location
on every high-confidence result.

| .ex files | Server | Initial ms | Save p50 ms | Save p95 ms | Before MiB | Peak MiB | Shutdown MiB |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | standalone | 55.5 | 1.4 | 2.4 | 90.5 | 96.6 | 94.6 |
| 2 | ElixirLS | 243.1 | 62.0 | 72.7 | 99.3 | 131.1 | 127.1 |
| 102 | standalone | 106.8 | 28.3 | 32.2 | 89.9 | 162.3 | 156.5 |
| 102 | ElixirLS | 272.1 | 66.2 | 86.8 | 98.5 | 200.2 | 192.2 |
| 1,002 | standalone | 357.7 | 194.9 | 209.7 | 89.3 | 241.8 | 184.1 |
| 1,002 | ElixirLS | 1,337.9 | 327.4 | 418.2 | 102.7 | 327.6 | 306.0 |
| 5,002 | standalone | 1,714.1 | 1,021.6 | 1,259.3 | 89.3 | 580.0 | 370.6 |
| 5,002 | ElixirLS | 19,171.8 | 1,387.7 | 1,864.2 | 98.6 | 957.2 | 723.1 |

Initial time runs from `initialized` to the first matching helper diagnostic.
It includes the initial build for ElixirLS and excludes VM startup for both
servers. Each save runs from sending `didSave` after the write to decoding
the expected publication over stdio. The client waits for that publication
before the next edit. Editor rendering and overlapping saves are excluded.

Memory is resident set size for the whole server process. The driver uses
`ps` after initialization but before the project scan, `wait4` for peak
RSS and `ps` one second after the shutdown response, before `exit`.
The standalone client first removes the folder and verifies the empty
publication. The worker has exited at that point. The ElixirLS probe uses
a single project per VM and retains its agent until exit. Both VMs can
retain loaded code, atoms and allocator memory. The remaining RSS includes
those costs even after the worker has released its snapshot.

## Reproduce the comparison

Run from the Sobelow checkout after the production build above.
`measure.py` needs Python 3.9 or later on macOS or Linux. Without
`--elixir-ls` it exercises just the standalone server. The optional
comparison requires Elixir 1.16 or later and builds only generated projects.

```sh
mix deps.get --only test
mix test test/e2e/editor_test.exs
els=$(mktemp -d)
git clone --depth 1 --branch v0.31.1 https://github.com/elixir-lsp/elixir-ls.git "$els"
(cd "$els" && MIX_ENV=prod mix deps.get --only prod && MIX_ENV=prod mix compile)
for run in 1 2 3; do
  python3 bench/editor/measure.py --elixir-ls "$els"
done
```

The [driver](measure.py) creates a controller and a helper. Each additional
source file defines ten list-processing functions. Twenty saves alternate
the controller argument between a literal and a request field. The client
never opens the helper. It checks the position, rule, confidence and whether
related information leads back to the controller.

## Library fit and next steps

For a first release limited to saved files, the current scan API is
sufficient. The worker uses `Sobelow.scan/1`, `report.snapshot` and
`Sobelow.Report.visible/1`. Reusing file-local work preserves the
cross-file changes that a scan of just the saved file would miss. The
[adapter](diagnostics.ex) currently relies on the internal
`Sobelow.Identity.relative/2` for legacy evidence paths and rereads referenced
files to translate columns. A public, root-relative location for each
step and structured parser positions would simplify a packaged integration.

A warm scan still enumerates and hashes inputs, rebuilds links and runs
rules. Coalescing saves bounds queued work. A save during analysis can
still wait for the current scan and the following one. For large projects,
measure cancellation and dependency-aware reanalysis against full scans
before promising interactive latency.

**Unsaved edits need a consistent source view.** The server requests no
buffer contents and ignores unsaved changes. Diagnostics therefore describe
the last saved state and may drift from the current buffer. Supporting
buffers would require versioned open/change/close tracking and a library
input that overlays text, additions and deletions on disk discovery.
Parsing, snapshot digests, template and config reads, and UTF-16 positions
must all use that same revision. Discard results if any contributing buffer
changes during analysis, include supported document versions when publishing,
and revert to disk on close.
