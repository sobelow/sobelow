# Editor diagnostics on save

Save a controller and Sobelow updates findings in its helpers, even if you
have never opened those files. Each warning includes a rule ID, check name,
confidence and location. Confidence describes the strength of the evidence.
Assess the potential impact separately.

**Use the Mix compiler if your team already uses ElixirLS.** One change to
the project enables diagnostics for everyone using its automatic builds.
Use the standalone server for native LSP links between files or to scan
without building the project. Choose one integration per project to avoid
duplicate warnings.

## Enable Sobelow in ElixirLS

1. Include Sobelow in the environment that ElixirLS builds. Its default is
   `:test`. Use a version that includes the editor integration. To share
   the unreleased version from `main`, use a Git dependency in `mix.exs`
   and commit the resulting `mix.lock`.

   ```elixir
   {:sobelow, github: "sobelow/sobelow", only: [:dev, :test], runtime: false}
   ```

   To test a local checkout, replace `github: "sobelow/sobelow"` with
   `path: "../sobelow"` and adjust the path for your machine.

2. Set `compilers: compilers()` in the keyword list returned by `project/0`.
   Add this function in the same Mix project module.

   ```elixir
   defp compilers do
     if System.get_env("ELS_MODE") == "language_server" and Mix.env() in [:dev, :test] do
       [:sobelow | Mix.compilers()]
     else
       Mix.compilers()
     end
   end
   ```

   If the project already customizes its compilers, use that list in both
   branches in place of `Mix.compilers()`. Keep `:sobelow` first so a syntax
   error in another compiler still allows a partial scan. The guard keeps
   ordinary Mix builds unchanged, including production builds that omit
   Sobelow. If you changed `elixirLS.mixEnv`, match both environment lists
   to the dependency.

3. Run `mix deps.get` and restart ElixirLS. Keep `elixirLS.autoBuild` enabled.
   The stock [ElixirLS launcher](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/scripts/language_server.sh)
   sets `ELS_MODE`. Keep your existing editor extension and server command.

Open the editor's Problems or quickfix list. A Sobelow warning contains
the ordered path as project-relative `file:line:column` locations. Select
an **Evidence for SBLW…** information entry to jump to a cross-file call.
The entry points back to the warning. It is part of the same finding.
Show information-level diagnostics if your editor hides them.
[ElixirLS v0.31.1](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/apps/language_server/lib/language_server/diagnostics.ex#L324-L403)
does not forward custom paths in compiler diagnostics as native related
links.

ElixirLS controls builds, combines these results with its other diagnostics
and may briefly clear diagnostics at the start of a build. Sobelow runs
synchronously during compilation. The first build also compiles the dependency.
If the project or its dependencies fail to load, fix that error first.
The integration requires a trusted project because ElixirLS runs Mix.

For an umbrella, add the compiler and dependency to each participating
child project. Mix runs the task with each child's settings and keeps
separate caches. To include shared configuration and dependencies
alongside all conventional children, use the standalone server at the
umbrella root with `workspace` enabled.

## Configure the scan

Both integrations use `Sobelow.scan/1` on saved files. They run the offline
engine and show all confidence levels by default. They do not read the CLI
file `.sobelow-conf`. Set the optional `:sobelow` key in the Mix project's
`project/0` result to adjust the editor scan.

```elixir
sobelow: [threshold: :medium, skip: true, ignore_files: ["lib/generated.ex"]]
```

For the standalone server, pass the equivalent JSON object as
`initializationOptions` in the language client.

```json
{"threshold": "medium", "skip": true, "ignore_files": ["lib/generated.ex"]}
```

| Option | Effect |
| --- | --- |
| `threshold` | Show findings at or above `low`, `medium` or `high`. Use atoms in Mix and strings in JSON. |
| `only`, `ignore` | Select or exclude a list of category or check names, such as `["Traversal", "XSS.Raw"]`. |
| `ignore_files` | Exclude specific file paths. |
| `skip` | Honor inline comments and `.sobelow-skips`. Defaults to false. |
| `baseline` | Apply a reviewed v2 baseline file independently of `skip`. |
| `include_mix_tasks`, `include_scripts` | Include Mix tasks or scripts. Both default to false. |
| `router` | Specify a router path. Automatic discovery runs by default with missing-router warnings silenced. |
| `workspace` | Scan conventional umbrella children under `apps/*` and the shared root. Defaults to false. |
| `incremental` | Reuse caller evidence and function results after checking current dependencies. Defaults to false. |
| `max_cache_bytes` | Limit the returned incremental cache per root. Requires `incremental: true`. Zero retains nothing. |
| `timeout_ms` | Stop a scan after this many milliseconds and show a coverage warning. Zero expires immediately. |
| `etf_depth`, `etf_clauses`, `etf_evaluations`, `etf_branches` | Set the [per-entry analysis limits](AGENT_INTEGRATION.md#analysis-limits) for the cross-file ETF check. Match the CI settings. |

To try incremental analysis with a 64 MiB cache per root and a ten-second
deadline, put this entry in the Mix project options.

```elixir
sobelow: [incremental: true, max_cache_bytes: 64 * 1024 * 1024, timeout_ms: 10_000]
```

Use this JSON object as the standalone client's `initializationOptions`.

```json
{"incremental": true, "max_cache_bytes": 67108864, "timeout_ms": 10000}
```

Both limits are unlimited when omitted. Eviction makes a later save
repeat work. It leaves coverage intact. A deadline applies to the scan
itself, including the initial cold scan. Choose it with enough time for
that first run. After a timeout the next save starts cold.

Start with the default snapshot on small projects. Validating dependencies
and passing a cache to a timed task can cost more than checking a few files
again. If repeated saves are slow, compare save latency and memory with
incremental analysis enabled. In a source checkout, `bench/editor/README.md`
shows how to measure both integrations.

Paths are relative to the project root. Restart the client after changing
settings. A filtered or suppressed finding loses its evidence entries too.
A coverage warning stays visible regardless of the confidence threshold.
A parse failure preserves findings from usable inputs. A later successful
scan clears the warning. For CI decisions, run `mix sobelow` separately.

## Use the standalone language server

Build or install the Sobelow escript from a version containing editor
support. From a trusted Sobelow checkout, run the following commands.

```sh
MIX_ENV=prod mix deps.get --only prod
MIX_ENV=prod mix escript.build
```

Configure a stdio language client to run the resulting executable with
`--lsp` as its only argument. Use an absolute path or put the executable
on `PATH`. Start the escript directly so stdout carries only LSP messages.
The server reads local files without evaluating the application's
`mix.exs` or compiling the application. It can run alongside ElixirLS
when the Mix integration is disabled.

Use a local Mix project as the workspace folder. Multiple folders should
be separate, non-overlapping projects. The server scans at initialization,
on save and on file create, rename, delete or watched-file events. Without
file watching, the next save picks up external changes. When enabled,
`.sobelow-skips` and the selected baseline are watched too. Clients that
advertise `publishDiagnostics.relatedInformation` receive the ordered
locations along each available evidence path. Other clients get the path
as text in the warning. Positions use UTF-16.

### Neovim

With the executable on `PATH`, add the following to your configuration.
The `:SobelowPath` command lets you select a step on the current line.
This example was tested with Neovim 0.13.0.

```lua
vim.lsp.config("sobelow", {
  cmd = { "sobelow", "--lsp" },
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

## Verify a save

When testing rapid saves in ElixirLS v0.31.1, let the initial workspace
index finish first. In a generated project we saw the
[symbol indexer](https://github.com/elixir-lsp/elixir-ls/blob/v0.31.1/apps/language_server/lib/language_server/providers/workspace_symbols.ex#L355-L411)
exit when Mix recompiled the same module during indexing.

In a disposable Phoenix project, add a helper in `lib/store.ex`.

```elixir
defmodule Demo.Store do
  def read(path), do: File.read(path)
end
```

Call `Demo.Store.read(params["path"])` from a controller action. Save the
controller without running the action. Find the `SBLW019` warning in
`lib/store.ex` and follow the evidence back to the controller. Change the
argument to `"guide.txt"` and save again. With the default settings, the
helper warning drops to low confidence and the path disappears. Replacing
`File.read(path)` with `path` clears the warning.

## Saved files and privacy

Diagnostics describe the last saved code. Unsaved changes can shift their
positions. Every scan rechecks the project, including links across files.
Large projects can take a second or more per save. The standalone server
combines queued saves and discards results from superseded scans.

By default Sobelow keeps a content-keyed snapshot of file-local inputs.
The [incremental option](usage-rules.md#repeated-library-scans) also retains
dependency information and function results. Both caches stay in memory.
The byte limit covers the returned cache. Working memory, concurrent roots
and the editor itself can require more. Removing a standalone workspace
folder or stopping its server discards its cache. The Mix compiler releases
its cache when the ElixirLS server process exits. Closing a single buffer
leaves the project active.

Use trusted source trees. Parsing can intern atoms for the lifetime of the
VM. Diagnostics sent to the editor include paths, names and evidence
labels. Sobelow omits source snippets, configuration values, exception
payloads and cache contents from editor messages.
