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

## Report and benchmark checks

After the escript build, CI runs two more checks on Elixir 1.20 and OTP 29.
The [report replay](compatibility.py) alters one real report at a time to
check comparison status and baseline pairing. The [benchmark tests](benchmarks.py)
use small fixtures to check evidence paths, cache modes and child process errors.

```sh
python3 -B -m test.integration.compatibility
python3 -B -m test.integration.benchmarks
```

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

## Offline replay

After building the escript, run the agent checks from the repository
root with Python 3.9 or newer. They use copies of the
[quality fixture](../fixtures/apps/quality) and synthetic edits.
The first two also run in the escript suite.

```sh
python3 -B -m test.integration.agent.smoke
python3 -B -m test.integration.agent.assistant_smoke
python3 -B -m test.integration.agent.review_smoke
```

The [smoke test](agent/smoke.py) exercises the same five operations on the
[native host](../support/agent/native.exs) and the escript's `--agent` and
`--mcp` modes, each with zero and 16 MiB cache budgets.
It compares all tool replies, replacing random tokens while preserving
their relationships. This includes coverage, CI status, evidence steps,
target changes, other regressions and errors. A top-level exception in
the fixture's Mix file and invalid project settings guard against loading
the target. A synthetic field name must stay out of both MCP result copies.

The replay changes two callers, restores them, changes only a field,
breaks parsing, inserts a blank line, renames and deletes a helper, and
restores the input. It also checks an unselected file link and moves a
recursive helper into the input of a decoder. The
[CLI runner](../../examples/agent/runner.py) checks tasks with no tool calls,
failed commands and invalid starts. The escript smoke suite runs the replay
in CI.

The [launcher replay](agent/assistant_smoke.py) uses stand-ins for the three
assistant commands and a real Sobelow process. It checks argument quoting,
shared scan settings, private temporary files and the generated editor
configuration. On systems with named pipes, the Lemieux stand-in edits a
caller before its first MCP message. The server must already have captured
the original input.

The protocol tests also check the two discovery methods. Clients that use
per-request metadata need `ttlMs` and `cacheScope` on discovery and tool
lists, even when caching is disabled. A successful configuration parse
alone cannot establish that a client can use the tools. When qualifying a
real client, confirm that it lists all five tools, sees a saved field change
and can use `verify_arguments` after restoring the caller.

### Client checks

For a repeatable client check, copy the public fixture to an empty
directory. Use the [generated settings](../../AGENT_INTEGRATION.md#connect-an-assistant)
with that copy as the root. Start the server and call `sobelow_scan` with
`{"scan":"start","limit":2}`. It should report 15 observations. In
`lib/page_controller.ex`, change only the argument to `Store.read` on
line 11 from `params["path"]` to `params["document"]`. Call
`sobelow_changes` with `{}`. Expect one `path_changed` and `needs_review`.
Pass the change's `explain_arguments` to `sobelow_explain`, look up its
rule and restore the caller. Pass the explanation's `verify_arguments`
to `sobelow_verify`. Expect
`pass`, a nonempty target change and an independent CI exit of 1.

These local checks used disposable client profiles. The Codex, Claude Code
and editor checks ran with networking disabled.

| Client | Observed behavior |
| --- | --- |
| Lemieux 1.5.0 | The runner verified tasks with zero and one tool call. A 28-second startup delay before the real MCP server also produced the expected first reply. |
| Codex CLI 0.177.3 | The app server completed the five calls with both generated TOML and the inline override. |
| VSCodium 1.143.1 | The VS Code extension API listed all five tools and completed the calls using the generated user configuration. |
| Claude Code 2.1.348 | `mcp get` reported a connected server. This checked startup only. |
| Python MCP SDK 1.30.0 | Discovery, concurrent calls, invalid references and targeted verification passed. |

## Runnable Phoenix repairs

Run `python3 -B -m test.integration.agent.phoenix_smoke` from a trusted scanner
checkout with a production escript. The [sample app](../fixtures/agent/phoenix) has its own
Mix project and lockfile. Use the newest supported Elixir with Hex and
Rebar installed. The script fetches the locked dependencies and runs
`mix test` in a temporary directory. With the packages cached, use
`HEX_OFFLINE=1`. The replay starts no HTTP listener or database.
Phoenix is only a dependency of this sample.

Each case opens a real `--agent` host and a separate MCP session before
introducing an edit. Plug.Test exercises the router and controller.

| Case | Edited behavior | What the test checks |
| --- | --- | --- |
| `title` | Return HTML where plain text is required | Keep the original title and text media type |
| `label` | Let the request choose the media type | Keep the server-selected type and the requested label |
| `theme` | Pass the preview field into an unchanged helper | Display the saved theme when the two fields differ |
| `badge` | Pass a caller-supplied label to a helper | Display only the server-defined status |

In the theme case the four ordinary tests pass on both revisions. The
finding IDs, grades, evidence basis and CI exit stay the same. The path
comparison identifies a different caller input. A fifth, focused test
distinguishes the saved and preview values. The starting tree already has
a high-confidence observation. A restored tree passes the regression
check while the independent CI exit remains 1.

The model-free replay checks each seeded edit, an unapproved edit, a
plausible wrong repair and the intended repair. Three wrong repairs pass
the scanner decision but fail a behavior test. The fourth loses a path
and still requires review. CI runs both this replay and
[the review controls](agent/review_smoke.py) without a model. To
repeat the tasks with Lemieux, see the [optional trials](../../tools/evaluation/README.md).
