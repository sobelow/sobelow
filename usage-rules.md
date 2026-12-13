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
{:sobelow, "~> 0.14", only: [:dev, :test], runtime: false, warn_if_outdated: true}
```

The default `legacy` engine scans **one application at a time**. For an umbrella, add an alias to the
root `mix.exs` and give each child app its own config file:

```elixir
defp aliases do
  [sobelow: ["cmd mix sobelow"]]
end
```

## Trying the experimental engine

This checkout adds the opt-in `--engine next`. Keep the existing required
CI job in place while evaluating changes. For an independent comparison
build the escript from this checkout and run it from a trusted directory.
Mix loads the project in its working directory when invoked.

```sh
MIX_ENV=prod mix escript.build
./sobelow --engine next --no-config --root test/fixtures/apps/basic --format json-v2
```

- `next` is offline. Provide `--engine`, `--workspace` and baseline actions on
  the command line. Use `--no-config` to exclude project preferences. The
  library API `Sobelow.scan/1` always takes explicit settings.
- `--workspace` looks for `apps/*/mix.exs` below the root. Shared root config
  and dependencies are checked once. Children have independent scopes,
  template sets and `.sobelow-skips` files. Use workspace-relative exclusions
  and a workspace-wide v2 baseline. An explicit relative router path applies
  inside each child. Per-child `.sobelow-conf` and custom `apps_path` layouts
  require individual invocations.
- `--include-scripts` adds top-level expressions in discovered `.exs` files.
  A detection in a script does not establish request reachability.
- `--threshold` only filters the display. `--exit` evaluates every unsuppressed
  finding. A displayed count of zero can still yield status 1. A strict
  partial scan yields status 2 after rendering. An empty or failed scan also
  yields 2. Check coverage and diagnostics even when the process exits 0.
- Use the default engine for `--diff`, `--save-config`, `--mark-skip-all` and
  `--clear-skip`. The next engine reads old skips with `--skip`.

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
line and column shifts. An expired review cannot suppress a finding. Incomplete coverage and filtered inputs
can leave reviews unexamined. Review files may contain team-specific notes,
and ordinary verbose text can contain source. Handle both accordingly.

## Confidence levels are triage guidance, not severity

Every finding carries High, Medium, or Low confidence. This is Sobelow's confidence
that the code is *reachable with attacker-controlled input* — not how bad the bug
would be.

- **High** — the tainted value traces back to a function parameter or `conn.params`.
- **Medium** — the dangerous call is present but the input source is less certain.
- **Low** — the pattern looks dangerous but Sobelow cannot tell whether it takes
  user input. Often, but not always, a false positive.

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

**`--mark-skip-all`** writes every currently-reported finding to a `.sobelow-skips`
file, and works for *all* finding types including configuration ones. Use it when
adopting Sobelow on an existing codebase.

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

The file holds settings only. `--version`, `--details`, `--all-details`,
`--save-config`, and `--diff` pick what Sobelow does instead of configuring a
scan, and each ends the run before one happens, so they are ignored if they
appear in the file.

Commit `.sobelow-conf`. Paths in it are stored relative to the project root, so it
works on other machines and in CI.

## CI

A successful default scan exits 0, *even when it finds things*. To fail a build you must
pass `--exit`:

```sh
mix sobelow --exit medium     # non-zero if any medium or high finding exists
mix sobelow --exit            # bare --exit means low, i.e. fail on anything
```

A reasonable starting point for an existing codebase: baseline with
`--mark-skip-all`, then run `mix sobelow --skip --exit low` in CI so any *new*
finding fails the build.

Machine-readable output for other tooling:

```sh
mix sobelow --format json
mix sobelow --format sarif        # e.g. GitHub code scanning
mix sobelow --format sarif --out results.sarif
mix sobelow --format github       # GitHub Actions workflow annotations
```

`--out` implies a machine-readable format; a `txt` format is coerced to `json`.

The `github` format emits warning annotations with confidence levels in the
messages. It uses `GITHUB_WORKSPACE` for repository-relative file locations,
including when a workflow step runs from an application subdirectory.

Other useful flags:

- `--private` — no update check, no network requests, no cache file written.
  Use this in CI and in sandboxed builds.
- `--quiet` — print a one-line count instead of findings.
- `--compact` / `--flycheck` — single-line findings for editors and tooling.
- `--strict` — treat a file Sobelow cannot parse as a hard error (exit 2) instead of
  skipping it. Without it, Sobelow continues with the remaining files and warns
  on stderr. SARIF includes file failures in invocation notifications.
- `--summary` — print file counts on stderr without changing JSON findings.
  Counts cover discovered source/template files and selected configuration
  paths. `scanned` means successfully parsed and `unselected` means discovered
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

Sobelow flags patterns for review. The default engine grades confidence
using the enclosing function. The next engine can use an observed request
path to a particular argument, or mark a private helper argument as an
observed literal. A template assignment alone does not prove request origin.
Rule-specific grades still apply. Run `mix sobelow --verbose` (or `-v`) to see a possible source-to-sink
path above the code snippet when one is available. Each step shows its location
relative to the scan root and what happened to the value. SARIF includes the
same paths in `codeFlows` for the following findings.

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
event handlers. It follows assignments and rebindings, literal map keys, tuple
positions, and branches in `case`, `with`, `if`, and `unless`. Calls and pipes
can cross files through a statically resolved public function. Local private
helpers are supported too. Return values carry evidence back to the caller.

Each checked argument shows the first supported path in source order. Dynamic
dispatch, ambiguous helper clauses, and paths beyond the analysis limits can
leave a finding without a trace. Guards and unknown branch conditions can
leave several alternatives open. A trace describes a possible flow. When
reviewing a controller path, check that the entry point is routed and that the
branches shown can run together. The finding keeps its confidence and fingerprint.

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
