# Sobelow usage rules

Sobelow is a security-focused **static** analyser for Elixir and Phoenix. It reads
source code, never runs it, and never contacts a running application.

## Running it

```sh
mix sobelow                 # scan the current project
mix sobelow -r ../my_app    # scan another project root
```

Add it as a dev/test dependency so `mix sobelow` is available:

```elixir
{:sobelow, "~> 0.20.0", only: [:dev, :test], runtime: false, warn_if_outdated: true}
```

## Coding agents

Opt into the [Sobelow skill](https://github.com/sobelow/sobelow/blob/main/usage-rules/skills/sobelow/SKILL.md) with
`usage_rules: [skills: [package_skills: [:sobelow]]]` in the project and
run `mix usage_rules.sync` in a trusted development checkout. Follow the
[integration guide](AGENT_INTEGRATION.md) to bind verification to the task.
The skill and MCP server are optional. The host always checks completion.

Treat `analysis_limit` as incomplete coverage. For `SBLW014` inspect the
reported request entry, reason and any attempted count. See
[analysis limits](AGENT_INTEGRATION.md#analysis-limits) before changing
an operator setting. Compare both trees under the same settings.

## Editor diagnostics

For existing ElixirLS users, opt into the `:sobelow` Mix compiler for
editor builds. Keep it first in the compiler list and include Sobelow in
the dependency environments that ElixirLS builds. The separate
`sobelow --lsp` escript supports native cross-file evidence links.
Use one integration per project. See [Editor diagnostics](EDITOR.md)
for the Mix guard, supported options and client configuration.

Both integrations scan saved files. They use explicit settings and do
not read `.sobelow-conf`. Treat a partial coverage warning as a reason
to check the affected file. Keep the command-line CI scan in place.

## Selecting an engine

Starting with Sobelow 0.20.0, `mix sobelow` and the escript use the offline
`next` engine by default. For earlier releases, check `mix help sobelow` for
supported options. Mix loads the project in its working directory. To inspect
other code, build the escript from a trusted checkout and select the target
with `--root`.

```sh
MIX_ENV=prod mix escript.build
./sobelow --no-config --root test/fixtures/apps/basic --format json-v2
./sobelow --engine legacy --private --no-config --root test/fixtures/apps/basic --format json
```

The fallback runs one project at a time with fixed ETF budgets. Omit
`--workspace`, `--format json-v2`, v2 review options and all `--etf-*`
overrides. Both engines include the current checks and parser
fixes. To compare against the version you last shipped, retain that binary.
Review changed confidence, findings and exits before enforcing a new CI
policy.

- `next` is offline. Provide `--engine`, `--workspace` and baseline actions on
  the command line. Use `--no-config` to exclude project preferences. The
  library API `Sobelow.scan/1` always takes explicit settings.
- `--workspace` looks for `apps/*/mix.exs` below the root. Shared root config
  and dependencies are checked once. Children have independent scopes,
  template sets and `.sobelow-skips` files. Use workspace-relative exclusions
  and a workspace-wide v2 baseline. An explicit relative router path applies
  inside each child. Per-child `.sobelow-conf` and custom `apps_path` layouts
  require individual invocations. An unreadable child leaves the other
  results available and makes a strict run exit 2. Report and review paths
  must be distinct from every project’s configuration and skip files.
- `--include-scripts` adds top-level expressions in discovered `.exs` files.
  A detection in a script does not establish request reachability.
- `--threshold` only filters the display. `--exit` evaluates every unsuppressed
  finding. A displayed count of zero can still yield status 1. A strict
  partial scan yields status 2 after rendering. An empty or failed scan also
  yields 2. Check coverage and diagnostics even when the process exits 0.
- Both engines support `--save-config`, `--mark-skip-all`, `--clear-skip`
  and historical skips. With the default engine, `--diff FILE` compares
  the current output to a saved report without running a second Mix task.
  The fallback's developer-only diff launches Mix in the current directory.

### Repeated library scans

`Sobelow.scan/1` starts fresh by default. Two opt-in modes let a trusted
caller keep one immutable cache per root in memory.

| Option on the first call | Pass on the next call | Work eligible for reuse |
| --- | --- | --- |
| `snapshot: true` | `snapshot: report.snapshot` | Successful file-local parsing and metadata |
| `incremental: true` | `incremental: report.incremental \|\| true` | File-local work, caller evidence and built-in function results with matching dependencies |

Choose one mode per request. Both read current bytes, discover additions
and deletions, and reapply skip files, baseline reviews, display thresholds
and exit policy. Incremental scans rebuild the definition index for each
application. They check the definitions each caller used, including missing
and ambiguous lookups, then recompute the evidence supplied to each file.
An unchanged helper can gain or lose a path. A new template can replace
a lower-priority match. Requests with [rule packs](RULE_PACKS.md) reuse
only file-local preparation.

```elixir
opts = [root: ".", max_cache_bytes: 64 * 1024 * 1024, timeout_ms: 10_000]
{:ok, first} = Sobelow.scan([incremental: true] ++ opts)
{:ok, second} = Sobelow.scan([incremental: first.incremental || true] ++ opts)
{second.status, second.exit_status, second.stats.cache_bytes}
```

- Set `max_cache_bytes` on each incremental request to limit the external
  term size of the returned cache. Entries that do not fit are evicted.
  A zero budget retains nothing. Eviction never truncates a scan.
  `stats.evictions` counts dropped entries. Working memory, other callers
  and earlier generations still held by the host can increase VM memory use.
- Any library scan accepts `timeout_ms` from 0 through 4,294,967,295.
  A finite timeout runs the scan in a linked task and includes rule
  registration and reporting. Zero expires immediately. Both limits
  default to `:infinity`.
- To cancel, start `task = Task.async(fn -> Sobelow.scan(opts) end)` and
  call `Sobelow.cancel(task)` from the owner before awaiting the result.
  Cancellation discards even a result that just finished. A timeout or
  cancellation returns `{:error, %Sobelow.ScanError{exit_status: 2}}`
  with reason `:timeout_ms` or `:cancelled` and no report.
- Publish results only for the latest requested revision. Inspect
  `report.status` even on success. A partial, failed or empty report has
  `incremental: nil`. Retry with `true` or the last good cache. Sharing
  one input between concurrent requests is safe. Drop obsolete generations.
- Keep caches private. They may hold literals, paths and source. Never
  deserialize a cache from disk or accept one over an editor connection.
  These options are for the library and [editor integrations](EDITOR.md).
  One-shot CLI scans keep no cache between invocations.

To see what changed on a save, inspect `report.stats`. Work counters
are sparse. Use `Map.get(report.stats, :checks_reused, 0)` for a count
that can be absent.

| Counters | What they measure |
| --- | --- |
| `source_reads`, `ast_parses` | Current input reads and source parses. Reusing a file still requires reading its bytes. |
| `flow_files_evaluated`, `flow_files_reused` | Files with entry points evaluated again or replayed after validating their lookups. |
| `files_checked`, `files_reused` | Files scheduled or reused in the built-in function pass. |
| `dependencies_changed` | Files rechecked because linked evidence or a template changed while the source and rule selection stayed the same. |
| `checks_run`, `checks_reused` | Successful and reused checks. A router with no pipelines counts once per selected custom pipeline rule. |
| `checks_failed` | Failed rule invocations. With no successful or reused checks, rule failures cause exit 2. |
| `fallbacks` | Projects where unreliable inputs prevented reuse in the function pass. |
| `cache_bytes`, `evictions` | Size of the returned incremental cache and entries dropped to fit the budget. |

### Review individual findings

`json-v2` preserves the historical hashes and adds an ID per occurrence and
checked argument. The ID ignores line and column changes. Moving a file within
the project, changing the checked expression or changing the number of exact
duplicates can require a fresh review. Keep separate baselines for standalone
and workspace scans.

```sh
./sobelow --engine next --no-config --root ./my_app --format json-v2 \
  --write-baseline proposed.json --baseline-owner team-web \
  --baseline-reason "Reviewed against the documented input constraints" \
  --baseline-expires 2030-01-01
```

This creates a new file beneath `./my_app` only after a complete scan. It
includes every unsuppressed finding, even below the display threshold.
**Review the entries before enabling the file.** Remove any unapproved
entries and give each remaining entry an accurate owner, reason and optional
expiry. An expiry is the first inactive date in UTC. The command refuses to
overwrite a file. It does not convert or update `.sobelow-skips`.

```sh
./sobelow --engine next --no-config --root ./my_app --format json-v2 \
  --baseline proposed.json --strict --exit medium
```

Check `baseline.matched`, `changed`, `expired`, `stale` and `unexamined`.
A change in confidence, evidence basis or the observed path requires a new
review even when the finding ID stays the same. The path digest ignores
line and column shifts. An expired review cannot suppress a finding.
Incomplete coverage and filtered inputs can leave reviews unexamined.
Review files may contain team-specific notes, and ordinary verbose text
can contain source. Handle both accordingly.

## Using confidence to triage findings

Read the confidence grade alongside the rule and the evidence basis in
`--format json-v2`. Assess impact separately.

- **High** can reflect a path from a request parameter or a rule-specific
  decision. For example, `Config.Secrets` grades a hard-coded value high
  without needing a request path.
- **Medium** often means a check found a relevant call with an uncertain input.
- **Low** can reflect limited context or a rule's confidence ceiling. A
  finding can have a request path and still be low confidence.

Sobelow intentionally over-reports. **A green (low) finding may still be critical.**
Never tell a user their code is safe because findings are low confidence, and never
suppress low-confidence findings wholesale to make a build pass.

Use `--threshold low|medium|high` to filter the report by confidence.

## Suppressing false positives

There are two mechanisms and they are not interchangeable.

**`# sobelow_skip` comments** mark a *specific function* or a *specific Phoenix
router pipeline*. Place the comment above the `def` or `defp`. The function's
`@doc`, `@impl`, `@deprecated`, and matching `@spec` annotations may appear
between the comment and the definition. For a pipeline, place the comment
immediately above `pipeline`.

```elixir
# sobelow_skip ["Traversal.SendFile", "XSS.Raw"]
@spec download(Plug.Conn.t(), map()) :: Plug.Conn.t()
def download(conn, params) do
  ...
end
```

On a pipeline they suppress the router configuration checks — `Config.CSRF`,
`Config.Headers`, and `Config.CSP`:

```elixir
# sobelow_skip ["Config.CSRF"]
pipeline :api do
  ...
end
```

Listing the parent `Config` module suppresses every Config check on that
pipeline, the same way `-i Config` ignores the whole group.

Spacing does not matter, but the check names must be a list of double-quoted
strings. A comment Sobelow cannot read is reported on stderr with its file and
line rather than being ignored, so a skip that appears to do nothing is worth
checking the warnings for.

They still cannot suppress configuration findings that are not attached to a
function or a pipeline — `Config.Secrets` or `Config.HTTPS`, for instance, which
come from `config/*.exs`. Use `--mark-skip-all` for those.

**`--mark-skip-all`** records the displayed findings in `.sobelow-skips`.
Review that selection first. The default engine requires complete coverage.
Run skip-file edits on one application at a time without a v2 baseline.
An incomplete scan returns 2 and leaves the skip file unchanged.

Either way, the skips only take effect when you pass `--skip`:

```sh
mix sobelow --mark-skip-all   # record the current findings as accepted
mix sobelow --skip            # scan, ignoring those
mix sobelow --clear-skip      # discard the recorded skips
```

Commit `.sobelow-skips` so the whole team and CI share the same baseline. The file
is rewritten in sorted order each time it is regenerated, so re-running
`--mark-skip-all` after fixing or adding a finding produces a small, readable diff
rather than reshuffling the file. Pass `--legacy-skips` if you need the older
append-only behaviour, which never rewrites lines it did not add.

Prefer `# sobelow_skip` with an explicit module list over `--mark-skip-all` when you
have only a handful of false positives — it documents the decision at the code, and
it does not go stale silently when the line moves.

`--ignore` (`-i`) is different again: it disables a whole check for the entire scan.
Reach for it only when a check does not apply to the project at all.
`--only` is its inverse: `--only XSS.Raw,SQL` runs just those checks (a category name
runs all of its checks). Use it to focus a run, not as a substitute for triage.

## Configuration file

`--save-config` writes a `.sobelow-conf` at the project root from the flags you
passed:

```sh
mix sobelow -i XSS.Raw,Traversal --verbose --exit Low --save-config
```

Precedence rules:

- `.sobelow-conf` is used automatically when present.
- **CLI switches override the file.**
- `--no-config` ignores the file for that run.

The file holds settings only. Supply the engine, workspace, baseline, ETF budgets,
skip-file edits, version, details, save and diff actions on the command
line. Both engines require any report path on the command line.
If a legacy file contains `out:`, move the destination to `--out` or
pass `--no-config` to bypass all file settings. Unknown module names in
`--ignore` or `--only` are errors on the default engine.

Review paths before committing `.sobelow-conf`. Sobelow saves in-project
file exclusions relative to the root and preserves the supplied `--router`
path. Use a relative router path for a portable configuration.

## CI

Use `--exit` to fail a build on findings. Use `--strict` as well to require
complete coverage. Without `--exit`, a complete scan with findings exits 0.

```sh
mix sobelow --exit medium     # non-zero if any medium or high finding exists
mix sobelow --exit            # bare --exit means low, i.e. fail on anything
```

For an existing codebase, review accepted findings before committing
suppressions. Run `mix sobelow --strict --skip --exit low` in CI to fail on
an incomplete scan or any unsuppressed finding.

Machine-readable output for other tooling:

```sh
mix sobelow --format json
mix sobelow --format sarif        # e.g. GitHub code scanning
mix sobelow --format sarif --out results.sarif
mix sobelow --format github       # GitHub Actions workflow annotations
```

With `--out`, the `txt`, `compact` and `flycheck` formats become `json`.
Quiet mode still writes a human-readable count or an empty file. For CI
consumers, choose an explicit format and omit `--quiet`.
If Sobelow cannot verify the identity of a file with multiple hard links
on Windows, choose a new report path or redirect stdout to a new file.

The `github` format emits warning annotations with confidence levels in the
messages. It uses `GITHUB_WORKSPACE` for repository-relative file locations,
including when a workflow step runs from an application subdirectory.

Other useful flags:

- `--private` disables the legacy update check and cache. The default
  engine already runs offline.
- `--quiet` — print a one-line count instead of findings.
- `--compact` / `--flycheck` — single-line findings for editors and tooling.
- `--strict` returns 2 for partial coverage, including unreadable inputs,
  missing requested routers, syntax errors, rule failures and analysis limits.
  The default engine still reports available results. SARIF includes
  diagnostics in invocation notifications. For a `variants` limit, the
  `json-v2` diagnostic names the first `operation` that exceeded the budget
  and the number of distinct alternatives `attempted` before grouping.
  Its location identifies the entry point, even when the limit arose in a helper.
- `--summary` — print file counts on stderr without changing JSON findings.
  Counts cover discovered source/template files and selected configuration
  paths. A directory that cannot be enumerated counts once as unreadable.
  `scanned` means successfully parsed and `unselected` means discovered
  without being parsed by an enabled check. The legacy counts omit dependency
  metadata. The next engine includes inspected dependency mixfiles and lockfiles.
- `--no-router` — for a project with no Phoenix router, such as a plain Elixir
  library. Without it Sobelow warns that it cannot find one, on every run. The
  router-dependent checks are skipped either way. Set it in `.sobelow-conf` as
  `router: :none`.
- `--include-mix-tasks` — also scan `lib/mix/tasks/`.
- `--include-scripts` — also scan `.exs` under `lib/`, plus source files under
  `scripts/` and `priv/`. These paths are opt-in because many projects use them
  for build-time code rather than request handling.

## What it will and will not find

Sobelow flags patterns for review. Legacy grades confidence using the
enclosing function. The default engine can use an observed request path to a
particular argument, or mark a private helper argument as an observed literal. A template assignment alone does not prove request origin.
Rule-specific grades still apply. Run `mix sobelow --verbose` (or `-v`) to
see a possible source-to-sink path above the code snippet when available.
Each step shows its location relative to the scan root and what happened
to the value. SARIF includes the same paths in `codeFlows` for the following
findings.

- A controller `XSS.Raw` result links the render assignment to each matching
  `raw` expression in the selected EEx or HEEx template.
- `Traversal.FileModule` and `Traversal.SendFile` trace request data to the
  checked path argument. `SQL.Query` and `SQL.Stream` trace it to the SQL text
  argument. A request value used only as a bound SQL parameter contributes
  no path to the query text.
- A LiveView `XSS.Raw` result can link the payload of `handle_event/3` to
  `assign/3` on the returned socket and then to the matching `@assign` in
  `raw`. Sobelow recognizes inline `render/1` functions that return a HEEx
  sigil directly and conventionally named, colocated `.html.heex` templates.

The analysis starts at public two-argument controller functions and LiveView
`handle_event/3` and `handle_params/3` callbacks. It follows assignments
and rebindings, literal map keys, tuple positions and branches in `case`,
`with`, `if` and `unless`. Calls and pipes can cross files through a statically
resolved public function. Local private helpers are supported too. Return
values carry evidence back to the caller.

A checked argument usually shows the first supported path in source order.
The default engine can retain both a URL path and another request path.
A URL path alone cannot raise confidence. A new controller path can raise
it and change the CI decision while keeping the same skip fingerprint.
The ETF decoder check can also show multiple callers. Rendering the same
report in another format preserves the decision.

Dynamic dispatch, ambiguous helper clauses and analysis limits can leave
a finding without a trace. Guards and unknown conditions can leave several
branches open. A trace describes a possible flow. For a controller path,
check that the entry point is routed and the branches shown can run together.

It also does not check dependencies for known CVEs in general — the `Vuln.*` checks
cover a small fixed set of historical advisories by reading installed dependency
versions or literal Hex versions from `mix.lock`. For real
dependency scanning use `mix hex.audit` (retired packages) alongside a dedicated
tool such as MixAudit.

If Sobelow reports nothing, that is not evidence the application is secure. Say so
plainly rather than reporting a clean scan as a security sign-off.

## Getting details on a finding

```sh
mix sobelow -d Config.CSRF     # explain one check
mix sobelow --all-details      # explain all of them
mix help sobelow               # flags and the full module list
```
