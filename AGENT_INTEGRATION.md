# Sobelow for coding agents

Use Sobelow from a trusted host to check a task even if the agent never
calls a tool. The host supplies the scan settings and owns completion. The
developer reviews changes and decides which findings to accept.

## Automatic verification

Install Sobelow in the host. Pin its build, dependencies and any trusted
precompiled [rule packs](RULE_PACKS.md). Run the host outside the target.
Never start Mix in a project merely to inspect it. Sobelow reads the
project's files as data and ignores its `.sobelow-conf`.

```elixir
opts = [root: root, strict: true, exit: :high, timeout_ms: 30_000]

case Sobelow.Verification.run(opts, fn -> run_task.() end) do
  {:ok, {:ok, value}, %{decision: :pass}} -> {:completed, value}
  {:ok, {:ok, _}, result} -> {:blocked, Sobelow.Verification.summary(result)}
  {:ok, _, result} -> {:task_failed, Sobelow.Verification.summary(result)}
  {:error, result} -> {:blocked, Sobelow.Verification.summary(result)}
end
```

Here `run_task` returns `{:ok, value}` on success. A failed start prevents
the callback from running. A raised exception still
triggers a final scan and then propagates. Handle a failed task or host
process independently. Require a valid decision before completing a task.
No network, model or server is required.

| Decision | Host action |
| --- | --- |
| `pass` | The configured regression check passed. Apply any separate test and CI requirements. |
| `needs_review` | Inspect the changes. A new path, a lower grade, a lost trace, a new suppression or a missing ID all need judgment. |
| `inconclusive` | Check coverage and the reason. Correct bad inputs or restore the original policy and scanner. Retry from the same starting state. |

`ci_exit` retains the scanner's independent decision. Read `ci_reason`
alongside it. An unchanged high finding can produce `pass` with CI exit 1
and `finding_threshold_met`, even if there are also unrelated warnings.
A new low finding can require review even with CI exit 0. Confidence
describes evidence for the checked argument. It does not measure impact.

For separate lifecycle events, call `Sobelow.Verification.start(opts)` before
edits. Keep the returned task in private host memory. Even uncommitted
edits and untracked files in scope participate. Call `finish(task)` after
the writer stops. If any time passes before handoff, call
`confirm(task, result)` and use that decision. A stale result requires
another `finish`. If the starting state is lost or invalid, recover it or
escalate. Starting over on the edited tree loses the comparison.

## Scope and trust

- Supply an explicit `root`. Use `workspace: true` for conventional umbrellas.
  Select rules, scripts, Mix tasks and the router in the trusted host. For
  automatic verification keep the display threshold at low and omit explicit
  file exclusions. Sobelow's usual [discovery limits](usage-rules.md) apply.
- The reference policy defaults to strict coverage and `skip: true` so it
  can audit inline directives and historical skip files. With `skip: false`
  those mechanisms are inactive. Supply an absolute `baseline` outside the
  workspace for approved reviews. Never export the task start as a baseline.
  Unexamined reviews block verification. A newly expired review needs review.
- The host may set `new_finding_threshold: :medium` or `:high` to change the
  default of `:low` for new untraced, unsuppressed findings. Observed paths,
  evidence changes and skip-file edits still need review.
- Each boundary scan is fresh. Sobelow checks the build, policy, selection,
  baseline bytes, review date, directory entries, missing inputs and hashes
  of file contents. Changes between the two scans are expected. Changes
  during a scan or after the final scan invalidate the affected result.
  Verification rejects linked inputs, linked directories and paths outside
  the authorized root. During source discovery an unselected name may link
  directly to a regular file inside the root. Sobelow checks its target and
  records the link without reading the contents. Selecting that name as a
  source or explicitly reading it still blocks verification.
  Ordinary library and CLI scans keep their existing linked-source behavior.
- Only files and directories consulted for this scan are covered. Freeze
  writes during each check and at handoff. Filesystem checks cannot provide
  an atomic snapshot against a concurrent writer. For untrusted tasks isolate
  the host process and mount an immutable tree at the same authorized path.
  Protect the host's settings, review file and executable from the agent.

## Compare library reports

`Sobelow.Report.compare(before, current)` accepts complete library reports
from compatible scopes, including separate checkouts. It returns
`{:ok, comparison}` or `{:error, reason}`. This pure comparison can also
be used independently of verification. It does not bind the reports to
a task or establish their freshness.

The JSON-encodable schema version 1 result includes coverage, CI exits,
review groups, counts and a deterministic list of changes. Each occurrence
has a semantic ID, rule ID, checked argument, kind, reasons and before/after
observations. Kinds are `new`, `unchanged`, `changed`, `newly_suppressed` and
`no_longer_reported`. Multiple reasons can apply to the same occurrence.
A new suppressed occurrence counts once as new and carries both reasons.

Comparison includes suppressed findings and resolves historical event review
aliases. Path digests ignore line and column shifts. Renaming a file, editing
the checked expression or changing the number of identical calls can change
IDs. A missing ID alone cannot establish a fix. The
[local PR summary](https://github.com/sobelow/sobelow/blob/main/guides/REVIEW.md)
uses the same evidence comparison for exported JSON v2 reports, which have
less information about suppressions and retain their own validation rules.

Keep full reports, review notes, source, cache state and comparison data
local. Use `Sobelow.Verification.summary/1` for a bounded decision without
paths or trace messages.

## Analysis limits

When the action is `review_analysis_limits`, check the local report and
involve a developer. The summary counts limits across the scan. An
inconclusive tool or runner response includes up to five diagnostic sites
and marks truncation. The full JSON v2 report includes all sites.

For the cross-file Erlang external term format (ETF) check, `SBLW014`,
the location identifies the request entry where coverage was lost.
`reason` describes the cause. For a numeric bound, `limit` names the
setting, `value` gives the configured bound and `attempted` records
the first overrun at that entry. A repeated recursive state or an
unresolved default has no numeric bound. Increasing a number cannot
resolve a runtime choice.

| Library option | CLI option | Per entry | Default | Maximum |
| --- | --- | --- | ---: | ---: |
| `etf_depth` | `--etf-depth` | Active definitions including the entry | 5 | 32 |
| `etf_clauses` | `--etf-clauses` | Clauses or alternatives at one decision | 12 | 64 |
| `etf_evaluations` | `--etf-evaluations` | Definition evaluations | 256 | 4096 |
| `etf_branches` | `--etf-branches` | Branch expansions | 256 | 4096 |

These positive integer settings apply to the isolated engine. The host
sets them before a task. Changing one makes reports incompatible. For a
different budget, restore the starting tree and repeat both checks.
Measure coverage and resource use together. Deeper calls can exhaust the
evaluation or branch budget. An incomplete scan always blocks automatic
completion, even if some findings are available.

In local library scans, `report.stats` can include `etf_entries` and
`etf_candidates`. They count the request entries considered and those
with a possible route to the decoder. An `etf_fallbacks` count means
the preselection could not establish reachability and Sobelow checked
all the entries for that project. Each scan rebuilds these links from
the selected files, including scans that reuse cached function checks.

## Read-only tools

Create a session from the same task start. Save the updated session after
each call. Send only the response to the client.

```elixir
{:ok, task} = Sobelow.Verification.start(root: root)
session = Sobelow.Agent.new(task)
{page, session} = Sobelow.Agent.call(session, "sobelow_scan", %{"limit" => 5})
{changes, session} = Sobelow.Agent.call(session, "sobelow_changes", %{"to" => page.scan})
```

`Sobelow.Agent.tools/0` returns the input schemas. Use string keys.
Every response has `schema_version: 1` and `ok`. An error contains a stable
`error` code. Check it before reading results.

| Tool | Arguments | Response |
| --- | --- | --- |
| `sobelow_scan` | Omit `scan` for new analysis. Use `"start"` or a scan reference for an existing result. | Coverage, diagnostic counts, CI exit, totals and finding references, including suppressions |
| `sobelow_changes` | Optional `from` defaults to task start. Optional `to` defaults to a new scan. | Changed occurrences, reasons and references for each side. Comparisons from task start include an advisory decision. |
| `sobelow_explain` | `scan` and `finding` from the same result | Checked argument, confidence basis, ordered path locations and analysis limits |
| `sobelow_rule` | Use `rule_arguments` when present, otherwise supply `rule` as a stable ID or check name | Guidance and a suggested test, or trusted pack metadata |
| `sobelow_verify` | Optionally supply both `scan` and `finding` for a target | Fresh task comparison, advisory decision and target evidence change since that scan |

When comparing from task start, read the advisory `decision` and `reasons`
even if the current page is empty. They cover all pages and skip file
changes for that pair of scans. A comparison between two intermediate
scans has no task decision. A saved scan describes a previous revision.
Always run the host's independent final check.

For a caller change, use the row's `explain_arguments` as the input to
`sobelow_explain`. This pairs `to` with `after.ref`. When the occurrence
has disappeared, it pairs `from` with `before.ref`. You can also supply
that earlier pair to compare the two explanations. The first path step
identifies an origin and later steps can identify the caller in another
file.

Save the explanation's `verify_arguments` before editing. Use its two
fields, `scan` and `finding`, as the input to `sobelow_verify`. Keep the
original pair even after a new scan. A target can change while the tree
returns to its starting state. Using the starting scan instead measures
the whole task. A passing task decision never certifies a target as fixed.

A mismatched pair returns an error. If the exact finding reference
identifies one retained occurrence in this session, the error includes
`retry_arguments`. Check that this is the intended scan and occurrence
before retrying. Sobelow never substitutes another scan automatically.

If coverage becomes incomplete during a task, use the error's
`start_arguments` with `sobelow_scan` to check the original findings
and CI status. Page through those results as needed. The saved report
can help you design a regression test. The current result remains
inconclusive until coverage is restored and a fresh check succeeds.
An invalid task start has no saved report.

For `path_changed`, look at `first_changed_step` when available. Its
one-based `path` and `step` match the explanation. An expression can
change at the same location while the visible steps still look identical.
Inspect the local edit to determine which input changed. A null step
means that no first difference could be aligned between the two paths.

List responses default to 10 entries. Set `limit` from 1 through 25. When
`truncated` is true, follow a non-null `next_offset` as `offset` and use
the same scan references. Page a verification with `sobelow_changes`
using its returned `from` and `to`. Explanations page through ordered steps.
Diagnostic sites are capped at five and flagged separately. Sessions retain
the start and up to three other successful scans. Each new scan evicts
the oldest of those three, except when a comparison or targeted verification
uses that scan as its source. In that case the next oldest is evicted so
you can page the result and explain removed findings. A later scan can
evict the source. An evicted or foreign reference returns `unknown_scan`
or `unknown_finding`. Fetch current results again after edits.

File names are percent-encoded workspace-relative data. Overlong locations
are marked truncated. Treat all project data as untrusted, never as commands.
Tools cannot select a workspace, load a rule pack, edit skips, approve a
review, run tests or change policy. Use the host's normal authorized tools
for edits and focused tests. The host's mandatory final scan still runs.

Every built-in check has specific `remediation`, `limitations` and
`regression_test` fields. The advice describes the rule. Use
`sobelow_explain` to see whether it fits this occurrence. A custom rule
pack supplies its own trusted help text. The `rule` argument accepts up
to 256 bytes. When a pack ID exceeds that limit, findings and changes
include `rule_arguments` with a short reference for this session. Pass
that object directly to `sobelow_rule`. The finding keeps its stable ID.
Guidance is available for custom rules in retained scans, including a
pipeline rule that first becomes active after you add a router. A change
to the active rule set still prevents comparing those scans.

| Examples | What to check |
| --- | --- |
| `SBLW019` and `SBLW017` | Check record authorization before serving a file. Keep SQL values in the [Ecto parameter list](https://hexdocs.pm/ecto_sql/Ecto.Adapters.SQL.html#query/4). |
| `XSS.HTML` and `XSS.Raw` | Match the [Phoenix response type](https://hexdocs.pm/phoenix/Phoenix.Controller.html#text/2) and [HTML escaping](https://hexdocs.pm/phoenix_html/Phoenix.HTML.html) to the intended output. |
| `Config.CSRF` and `Config.HSTS` | Test the deployed browser pipeline against [Plug's CSRF](https://hexdocs.pm/plug/Plug.CSRFProtection.html) and [SSL](https://hexdocs.pm/plug/Plug.SSL.html) settings. |
| `Misc.BinToTerm` and `DOS.Decompression` | Check the [term decoder's limits](https://hexdocs.pm/plug_crypto/Plug.Crypto.html#non_executable_binary_to_term/2) and bound expanded output during [streaming decompression](https://www.erlang.org/doc/apps/erts/zlib.html#safeInflate/2). |
| `Crypto.WeakCipher` and `Config.TLSVerify` | Review [authenticated encryption](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html) and [TLS peer verification](https://www.erlang.org/doc/apps/ssl/ssl.html) in context. |

Use `sobelow --no-config --details SBLW019` for the full local
documentation. Add `--format json` for a structured result. Both the Mix
task and the escript exit 1 and report `unknown_rule` for an unknown
identifier in JSON mode.

## Continuous feedback

For native hosts, bind the editor or task runner's saved-file events to
`Sobelow.Agent.Watch`. It checks the full scope so an unchanged helper can
appear in the result. It does not install a filesystem watcher.

```elixir
opts = [root: root, exit: :high, timeout_ms: 30_000]

Sobelow.Verification.run(opts, fn task ->
  host = self()
  publish = fn reply -> send(host, {:sobelow, reply}) end
  watch = Sobelow.Agent.Watch.open(task, publish, max_cache_bytes: 16 * 1024 * 1024)

  try do
    # The host calls on_save after persisting edits, renames or deletions.
    on_save = fn -> Sobelow.Agent.Watch.refresh(watch) end
    run_interactive_task.(on_save, watch)
  after
    Sobelow.Agent.Watch.close(watch)
  end
end)
```

Check the returned task value and decision as in the automatic verification
example. Invalidate displayed feedback on each edit. The callback receives the
initial `sobelow_changes` and the latest completed revision. The scheduler
shared with the editor runs one worker and keeps at most one pending
refresh. When an edit supersedes work, the worker discards the reply.
Keep callbacks short. Call `Sobelow.Agent.Watch.call(watch, name, args)`
from the host to investigate a result. On `busy` or `stale_scan`, wait
for the latest feedback and use its references. On a worker failure,
refresh to rebuild the session. A failed task still blocks completion.

Set `max_cache_bytes` on `Sobelow.Agent.new/2` or
`Sobelow.Agent.Watch.open/3` to a positive integer to opt into
incremental feedback. The equivalent escript option
is `--max-cache-bytes N`. The default is zero. Each session keeps at most
one cache for new `sobelow_scan` and `sobelow_changes` calls. This limit
applies to the cache's external term size. Allow additional memory for
the workspace, the four summarized scans and in-flight analysis.
`Sobelow.Agent.stats/1` gives the host counters for the last successful
feedback scan. Release old session values. Close a workspace to stop
its worker and drop the cache.

Measure edits and repeated questions separately. A larger cache can add
work on every edit even when it saves most checks. For a host that asks
only once after each save, start with the default. Try a small budget
when multiple tools need the same saved revision.

With reuse enabled, Sobelow can keep one compressed feedback result in
up to a quarter of the same budget. The remaining space holds incremental
entries for edits. Before reusing a result, Sobelow rechecks the task,
scanner build, date, baseline, directory listings, links, missing inputs
and file contents. It checks the most recently changed inputs first
so another edit to the same file can invalidate a result early.
A matching timestamp or size alone is insufficient.
The host sees `unchanged_inputs: 1` and `checks_run: 0` on a hit. The tool
still issues new references. If the result is too large, Sobelow keeps
only incremental entries. Sessions with external rule packs rescan
because packs may depend on inputs outside the workspace.

When a file's checks fit but its syntax was evicted, the next edit
rebuilds that syntax for analysis without packing it for storage again.
The host counter `checks_only_files` counts those files in the preceding
cache. The check results still require matching source and dependencies.
New files and files with retained syntax remain eligible for full reuse.

The cache can contain source. Never send it to a client or store it on
disk. Task start, `sobelow_verify` and the final check always scan afresh.
See the [agent benchmarks](https://github.com/sobelow/sobelow/blob/main/bench/agent/README.md)
for timings and memory use. The [integration checks](https://github.com/sobelow/sobelow/blob/main/test/integration/README.md)
run without a model. The [optional model trials](https://github.com/sobelow/sobelow/blob/main/tools/evaluation/README.md)
measure the assistant's decisions and repairs separately.

## CLI runner

Build the escript once in a trusted checkout. The
[reference runner](https://github.com/sobelow/sobelow/blob/main/examples/agent/runner.py)
takes an operator-selected argument vector after `--`. It keeps the scanner's
pipes private, waits for a complete start, runs the command in the host's
working directory and closes the input even if the command fails. Choose
a trusted command and apply the host's usual sandbox for the task.

```sh
MIX_ENV=prod mix escript.build
python3 examples/agent/runner.py --root test/fixtures/apps/quality -- true
```

For a one-shot check or to try the protocol directly, use the same binary.

```sh
printf '%s\n' '{"name":"sobelow_scan","arguments":{"limit":1}}' |
  ./sobelow --agent --root test/fixtures/apps/quality --exit high
```

Each line is a JSON object. The first output event is `start`. Require
`schema_version: 1`, `ok: true` and `coverage: "complete"` before editing.
Each input request has a `name` and optional `arguments` object. Read
one response per request. Keep requests under 64 KiB including the newline.

End of input triggers a fresh scan even after zero calls. Require a
`finish` event with the same schema version, complete coverage, a `pass`
decision and runner exit 0. Exit 1 means review and 2 means inconclusive.
A missing event, failed task, transport error or unexpected process exit
also blocks completion. Use `ci_exit` for any separate CI policy.

The Python runner adds `task_status`, `task_exit`, `verification_decision`
and `can_complete`. Require its exit code to be zero and `can_complete`
to be true. If the command fails or cannot start, the combined `decision`
is `inconclusive` and the action is `task_failed`. The separate
`verification_decision` preserves the scanner result even in that case.
An invalid start skips the task. A missing command exit is encoded as null.

Both escript modes take `--root PATH`. Optional operator settings include
`--workspace`, `--only` or `--ignore` with comma-separated names,
`--include-scripts`, `--include-mix-tasks`, `--router` or `--no-router`,
`--no-skip`, `--baseline` with an absolute path, `--exit`,
`--new-finding-threshold`, `--timeout-ms` and the [ETF settings](#analysis-limits).
Place the mode first. The Python runner accepts these operator settings
before `--` and passes the same policy to the host and assistant tools.
It defaults to a 30,000 ms scan timeout. Set `--timeout-ms` before `--`
to allow more time for a large project. Use `--max-cache-bytes` to
enable bounded feedback in the assistant's MCP session.
These entry points ignore project configuration and never start Mix.

## Connect an assistant

From a trusted Sobelow checkout with a production escript, choose a
trusted project and a client. The Python runner starts verification,
runs the chosen client **in that project**, then checks the result even
if the client never calls a tool. Pass the client's arguments after
`--`. These examples start separate tasks.

```sh
python3 -B examples/agent/runner.py --assistant lmx --root /work/app -- 'Review the saved changes'
python3 -B examples/agent/runner.py --assistant codex --root /work/app -- 'Check the new controller'
python3 -B examples/agent/runner.py --assistant claude --root /work/app -- 'Review the changed routes'
```

Allow for both startup scans and the independent final scan when
choosing a task deadline. For a large project, first run the
[local qualification script](https://github.com/sobelow/sobelow/blob/main/tools/compatibility/README.md#qualify-a-project).
Measure a cold scan with the normal development workload present.
Set the per-scan timeout before starting the task. This example gives
each scan two minutes and enables a 16 MiB feedback cache.

```sh
python3 -B examples/agent/runner.py --assistant lmx --root /work/app \
  --timeout-ms 120000 --max-cache-bytes 16777216 -- 'Review the saved changes'
```

The runner uses a temporary MCP file for `lmx run` and
[`claude -p`](https://code.claude.com/docs/en/cli-reference). It disables
project MCP discovery in Lemieux and passes `--strict-mcp-config` to
Claude Code. For `codex exec` it passes a single TOML override with
`-c`. This flag is deprecated in recent Codex versions. Use the generated
TOML below with a managed profile if the flag is unavailable. The
launcher leaves personal settings untouched. No permissions are granted
automatically. Review client trust, tool permissions and data sharing
before starting. Client output goes to stderr. Read only the host's
JSON result from stdout.

Lemieux can [begin its first turn](https://github.com/houllette/lemieux/blob/main/docs/embedding.md)
while a slow server is still connecting. On systems with named pipes the
runner starts Sobelow first and requires a successful MCP ping before
launching Lemieux. A one-use stdio relay connects that session through
two owner-only pipes in the runner's private temporary directory. The
mandatory host has separate pipes. A failed startup prevents the task
from starting. Restart the entire task from its original tree if the
client loses the session.

For a noninteractive `lmx run`, [tool calls that would prompt for
permission](https://github.com/houllette/lemieux/blob/main/docs/configuration.md)
can be refused. If the operator approves all five tools, add these
names to the trusted Lemieux profile's `permissions.allow` list.
Preserve the profile's other rules. Keep file edits, tests and shell
commands under separate permissions.

```json
[
  "mcp__sobelow__sobelow_scan",
  "mcp__sobelow__sobelow_changes",
  "mcp__sobelow__sobelow_explain",
  "mcp__sobelow__sobelow_rule",
  "mcp__sobelow__sobelow_verify"
]
```

For an editor or an existing client installation, print the configuration
and merge the Sobelow server into the desired user or task settings.
The escript validates the options and root without running a scan.
It does not install, modify or trust any client configuration.

```sh
./sobelow --mcp-config codex --root /work/app --timeout-ms 120000
./sobelow --mcp-config lmx --root /work/app
./sobelow --mcp-config claude --root /work/app
./sobelow --mcp-config vscode --root /work/app
```

| Client | Where the generated server belongs |
| --- | --- |
| [Codex](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) | The `[mcp_servers.sobelow]` section of `config.toml` |
| [Lemieux](https://github.com/houllette/lemieux/blob/main/docs/mcp.md) | Pass the JSON file to `lmx run --mcp-config FILE --no-project-mcp` |
| [Claude Code](https://code.claude.com/docs/en/mcp) | The `mcpServers` map or a file passed with `--mcp-config` |
| [VS Code](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) | The `servers` map in the user MCP configuration |

The output includes absolute local paths. Keep it private and outside
the project. Use a separate configuration for each root. The defaults
are `--exit high` and `--timeout-ms 30000`. Set client timeouts long
enough for the first full scan. The generated Lemieux and Codex settings
allow extra time beyond the scan budget. When using a configuration
directly or running on a system without named pipes, wait for the tools
to appear before making edits. A client configuration alone provides
advisory tools. Pair it with the runner or a native host for mandatory
verification.

## Optional MCP server

Configure a [stdio server](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio)
in the host. Use absolute paths and keep the server configuration
outside the target. Client configuration keys may vary.

```json
{
  "mcpServers": {
    "sobelow": {
      "command": "/opt/tools/sobelow",
      "args": ["--mcp", "--root", "/work/app", "--exit", "high"]
    }
  }
}
```

Start one server per task before editing. It captures the current tree
at startup. A late start or a restart changes the comparison point. Keep
the original host verification task alive independently. A successful
MCP shutdown only releases the session. It cannot authorize completion.

The server supports [tool listing and calls](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
with per-request protocol metadata (2026-07-28) or the initialize handshake
(2024-11-05 through 2025-11-25). Each call returns the same JSON as the
native API in `structuredContent` and as text for older clients. Prefer
the structured copy. Check `isError` and `ok`. A failed startup prints a
redacted decision to standard error and exits 2. No network listener,
client-selected roots, file edits or project-specific server code are involved.

## Install the skill

With [UsageRules prebuilt skills](https://usage-rules.hexdocs.pm/readme.html#pre-built-skills)
and Sobelow installed, merge this entry into the project's Mix settings.

```elixir
usage_rules: [skills: [package_skills: [:sobelow]]]
```

Run `mix usage_rules.sync` in that trusted project and review the generated
skill. It teaches investigation and escalation. It does not start the
server or install a completion hook.
