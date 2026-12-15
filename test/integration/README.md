# Integration tests

Run these checks from the root of a trusted checkout. Finish `mix test`
first because tests can temporarily change the fixture trees.

```sh
mix deps.get
MIX_ENV=prod mix escript.build
bash test/escript_smoke.sh
```

The escript suite runs these programs in separate processes. Their
assertions rely on the compiled scanner, independent VM state or
disposable builds. Mix skips these scripts during normal test discovery.

| Check | Program |
| --- | --- |
| Default and fallback outputs on a frozen fixture | [Cutover](cutover.exs) |
| Registered checks and an independently compiled rule pack | [Extensions](extensions.exs) |
| Request fields, aliases and filters | [Field matrix](field_matrix.exs) |
| Fresh and incremental results across edits and reversals | [Seeded edits](incremental_edits.exs) |

For a comparison with historical builds, see the
[compatibility tools](../../tools/compatibility/README.md).

## Editor diagnostics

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
- The [editor test](editor.py) launches the production escript and the
  [official ElixirLS release](https://github.com/elixir-lsp/elixir-ls/releases/tag/v0.31.1).
  It unpacks the Sobelow Hex archive as a path dependency of a disposable
  Mix project without preloading modules into the server. The test checks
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
python3 -B -m test.integration.editor
python3 -B -m test.integration.editor --incremental
bash test/elixir_ls_smoke.sh
```

## Assistant launchers

Run `python3 -B -m test.integration.agent.smoke` to check the stdio
adapters on a disposable project.

Run `python3 -B -m test.integration.agent.assistant_smoke` to check
the client configurations. The test starts a real Sobelow process and
uses stand-ins for the assistant commands.
