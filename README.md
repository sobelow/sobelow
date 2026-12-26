# Sobelow

[![Module Version](https://img.shields.io/hexpm/v/sobelow.svg)](https://hex.pm/packages/sobelow)
[![Hex Docs](https://img.shields.io/badge/hex-docs-lightgreen.svg)](https://hexdocs.pm/sobelow/)
[![Total Download](https://img.shields.io/hexpm/dt/sobelow.svg)](https://hex.pm/packages/sobelow)
[![License](https://img.shields.io/hexpm/l/sobelow.svg)](https://hex.pm/packages/sobelow)
[![Last Updated](https://img.shields.io/github/last-commit/sobelow/sobelow.svg)](https://github.com/sobelow/sobelow/commits/main)

Sobelow is a security-focused static analysis tool for Elixir & the
Phoenix framework. For security researchers, it is a useful
tool for getting a quick view of points-of-interest. For
project maintainers, it can be used to prevent the introduction
of a number of common vulnerabilities.

Currently Sobelow detects some types of the following
security issues:

* Insecure configuration
* Known-vulnerable Dependencies
* Cross-Site Scripting
* SQL injection
* Command injection
* Code execution
* Weak cryptographic algorithms
* Denial of Service and resource exhaustion
* Directory traversal
* Unsafe serialization

Potential vulnerabilities are flagged in different colors
according to confidence in their insecurity. High confidence is
red, medium confidence is yellow, and low confidence is green.

A finding is typically marked "low confidence" if it looks
like a function could be used insecurely, but it cannot
reliably be determined if the function accepts user-supplied
input. i.e. **If a finding is marked green, it *may* be
critically insecure, but it will require greater manual
validation.**

**Note:** This project is in constant development, and
additional vulnerabilities will be flagged as time goes on.
If you encounter a bug, or would like to request additional
features or security checks, please open an issue!

## Table of Contents
- [Installation](#installation)
  - [To Use](#to-use)
- [Editor diagnostics](#editor-diagnostics)
- [Agent verification](#agent-verification)
- [Scan engines and migration](#scan-engines-and-migration)
- [Options](#options)
- [Configuration Files](#configuration-files)
- [False Positives](#false-positives)
- [Modules](#modules)
- [Usage Rules](#usage-rules)
- [Umbrella Apps](#umbrella-apps)
- [Development and Coverage](#development-and-coverage)
- [Updates](#updates)

## Installation

To use Sobelow, you can add it to your application's dependencies.

```elixir
def deps do
  [
    {:sobelow, "~> 0.20.0", only: [:dev, :test], runtime: false, warn_if_outdated: true}
  ]
end
```

You can also install Sobelow globally by executing the following
from the command line:

    $ mix escript.install hex sobelow

To install the development version from `main`, run this command.

    $ mix escript.install github sobelow/sobelow

### To Use

Run the scanner from the project root.

- With a project dependency, run `mix deps.get` and then `mix sobelow`.
- With a global escript, add the escript directory (usually `~/.mix/escripts`)
  to `PATH` and run `sobelow`.

## Editor diagnostics

Already using ElixirLS? Enable the optional `:sobelow` Mix compiler for
editor builds. Saving a controller updates warnings in unopened helpers
and adds selectable locations at calls that explain the finding.
Everyone using the project's ElixirLS configuration gets the same checks.

The escript also provides `sobelow --lsp` for clients that want native
links between files or a scan without building the project. Use one
integration per project. See the [editor setup guide](EDITOR.md) for
installation, settings and an example you can verify on save.

## Agent verification

Use [the task verification guide](AGENT_INTEGRATION.md) to check every
task, including ones where the agent never runs Sobelow. A fresh comparison
can detect a new request path to an unchanged helper even when all finding
IDs and confidence totals stay the same.

Use `Sobelow.Agent` in an Elixir host, `sobelow --agent --root PATH` in a
CLI runner or `sobelow --mcp --root PATH` for local MCP tools. Each offers
the same five read-only operations. To [configure an assistant](AGENT_INTEGRATION.md#connect-an-assistant),
run `sobelow --mcp-config CLIENT --root PATH` with `lmx`, `codex`, `claude`
or `vscode`. The Hex package also includes a
[UsageRules skill](AGENT_INTEGRATION.md#install-the-skill).
Use `Sobelow.Agent.Watch` to refresh feedback after saves. Incremental
reuse is opt-in and limited to feedback.

An incomplete scan blocks verification. See [analysis limits](AGENT_INTEGRATION.md#analysis-limits)
for the request location, reason and per-entry budgets used by the
cross-file ETF check. Run the [local qualification check](https://github.com/sobelow/sobelow/blob/main/tools/compatibility/README.md#qualify-a-project)
to compare fresh and repeated feedback on a stable checkout.

## Scan engines and migration

Starting with Sobelow 0.20.0, the Mix task and escript use the offline
`next` engine by default. Pass `--engine legacy` to use the previous pipeline.
Both engines share checks and parser fixes. Keep a copy of your previous
executable for an independent comparison.

Run both commands from a trusted scanner checkout against the same project.
Set the same rule selection, skips and exit policy on each invocation.

```sh
mix sobelow --engine legacy --private --no-config --root test/fixtures/apps/basic --format json
mix sobelow --no-config --root test/fixtures/apps/basic --format json
```

**Check CI policy before upgrading.** A path from request data to a helper
can change a finding's confidence. `--threshold` controls the display, while
`--exit` considers every unsuppressed result. A strict partial scan reports
the available findings and exits 2. Empty and failed scans also exit 2.
Use `--format json-v2` to inspect coverage, diagnostics, paths, review IDs,
suppressions and the CI decision together.

Existing `.sobelow-skips` files work with `--skip`. To try the fallback,
use `--engine legacy --private --format json` on an individual application
and omit workspace options, v2 reviews and all `--etf-*` budget overrides.
The fallback uses fixed ETF budgets. Both engines require `--out` on the
command line for each report file. Move any configured `out:` path
to the invocation. Review unknown module names in `--ignore` and `--only`.

In a source checkout, see the
[migration guide](https://github.com/sobelow/sobelow/blob/main/guides/CUTOVER.md)
for known differences. The
[contributor guide](https://github.com/sobelow/sobelow/blob/main/guides/README.md)
links to the comparison tools, labeled tests and benchmarks.

The [local review guide](https://github.com/sobelow/sobelow/blob/main/guides/REVIEW.md)
shows how to compare complete base and head JSON v2 reports against a
trusted baseline with `tools/review/review.exs`. Its example changes a
caller and reopens a review in an unchanged helper.

The library API works offline and supports concurrent requests. It reads files
without loading the target Mix project, starting named collectors, writing
output or halting the VM. A completed report can be rendered more than once.

```elixir
{:ok, report} = Sobelow.scan(root: "test/fixtures/apps/basic", strict: true, exit: :high)
visible = Sobelow.Report.visible(report)
json = Sobelow.Report.render(report, "json-v2")
sarif = Sobelow.Report.render(report, "sarif")
{report.status, report.exit_status, length(visible)}
```

For repeated scans in one VM, opt into [incremental analysis](usage-rules.md#repeated-library-scans).
Sobelow reads current files and reuses work whose dependencies still match.
Changing a caller can change the evidence reported in an untouched helper.

```elixir
opts = [root: ".", max_cache_bytes: 64 * 1024 * 1024, timeout_ms: 10_000]
{:ok, first} = Sobelow.scan([incremental: true] ++ opts)
{:ok, second} = Sobelow.scan([incremental: first.incremental || true] ++ opts)
Map.take(second.stats, [:checks_reused, :files_checked, :cache_bytes, :evictions])
```

Invalid requests, timeouts and cancellations return `{:error, %Sobelow.ScanError{}}`.
Keep raw reports, snapshots and incremental caches private. They may contain source code.
For review files and workspace rules, see [Usage Rules](usage-rules.md).
Trusted callers can supply precompiled [custom rule packs](RULE_PACKS.md).

## Options

Resolve `--root` and `--out` from the working directory. File exclusions,
review files and router paths are relative to the application root, or
can use absolute paths.

  * `--engine legacy|next` - Select the scan engine explicitly on the command line.
  The default is `next`. It runs offline and supports workspaces and v2 reviews.

  * `--workspace` - Combine conventional umbrella applications and shared
  configuration. See [Umbrella Apps](#umbrella-apps).

  * `--baseline PATH` - Load reviewed v2 entries. `--write-baseline PATH`
  creates a new review file after a complete scan. See [Usage Rules](usage-rules.md)
  for ownership, reason and expiry options.

  * `--root` or `-r` - Specify the application root directory.
  Accepts a path argument, e.g. `../my_project`.

  * `--verbose` or `-v` - Print code snippets and additional
  finding details.

  * `--ignore` or `-i` - Ignore given finding types. Accepts a
  comma-separated list of module names, e.g. `XSS.Raw,Traversal`.

  * `--only` - Run only the given finding types. Accepts the same
  comma-separated module names as `--ignore`, e.g. `XSS.Raw,SQL`. A
  category runs all of its checks, and `--ignore` still applies on top.
  Unknown names are an error.

  * `--ignore-files` - Ignore files. Accepts a comma-separated
  list of file names, e.g. `config/prod.exs`.

  * `--include-mix-tasks` - Also scan `lib/mix/tasks/`.

  * `--include-scripts` - Also scan `.exs` under `lib/`, and source files under
  `scripts/` and `priv/`.

  * `--etf-depth`, `--etf-clauses`, `--etf-evaluations`, `--etf-branches` -
  Set the [analysis limits](AGENT_INTEGRATION.md#analysis-limits) for
  `Misc.BinToTerm` per request entry. Supply positive integers on the
  command line with the default engine.

  * `--details` or `-d` - Get documentation by category, check name
  or rule ID, e.g. `Traversal.FileModule` or `SBLW019`.

  * `--all-details` - Get details of all finding-types.

  * `--private` - Skip update checks on the legacy engine. The default is offline.

  * `--out PATH` - Save a report. With a file destination, `txt`, `compact`
  and `flycheck` become `json`. Quiet output stays a human-readable count
  or an empty file. For CI, specify a report format such as `--format sarif`
  and omit `--quiet`. Both engines require `--out` on each invocation
  and omit it from saved settings.
  Choose a new path if Windows reports multiple hard links and Sobelow
  cannot tell whether the file also holds settings, skips or a baseline.

  * `--diff FILE` - Compare a scan with a saved report in the same format.
  The default compares the current output. The fallback starts a separate Mix task.

  * `--summary` - Print discovered, scanned, ignored, unreadable, unparseable,
  and unselected file counts on stderr. JSON findings keep their existing fields.
  Non-strict scans warn when source or templates cannot be read or parsed;
  SARIF also includes these warnings as invocation notifications.

  * `--strict` - Return 2 when coverage is partial, including unreadable inputs,
  parse failures, rule failures or analysis limits. Available results still print.

  * `--router` - Specify router location. This only needs to be
  used if the router location is non-standard. Accepts a path
  argument, e.g. `my/strange/router.ex`.

  * `--no-router` - Scan a project that has no Phoenix router, such as a plain
  Elixir library. Sobelow otherwise warns that it cannot find one. The
  router-dependent checks (`Config.CSRF`, `Config.CSRFRoute`, `Config.Headers`,
  and `Config.CSP`) are skipped either way, since there is nothing for them to
  inspect. This is shorthand for `--router :none`, which can also be set in
  `.sobelow-conf` as `router: :none`.

  * `--exit` - Return 1 when an unsuppressed finding reaches the specified
  confidence of `low`, `medium` or `high`. Bare `--exit` means `low`. The
  finding-based exit decision is disabled unless set by the CLI or configuration.

  * `--threshold` - Display findings at or above a confidence level
  of `low` (default), `medium`, or `high`.

  * `--format` or `-f` - Specify findings output format. Accepts `txt`, `json`,
  `sarif`, `github`, `quiet`, `compact`, or `flycheck`. The default also supports `json-v2`.

      Note that options such as `--verbose` will not work with the `json` format.
      All `json` formatted findings contain a `type`, `file`, and `line` key.
      Other keys may vary.

      `github` emits GitHub Actions workflow annotations. Each finding is a
      warning with its confidence level in the message. Locations are relative
      to `GITHUB_WORKSPACE` when set, so scans from a subdirectory attach to the
      repository's files. Otherwise, locations are relative to the current
      directory. Findings without a location use line 1, column 1.

  * `--quiet` - Return a single line indicating number of findings.
  Otherwise, return no output if there are no findings.

  * `--compact` - Minimal, single-line findings with output colorised
    according to confidence.

  * `--flycheck` - Minimal, single-line findings that are compatible
    with flycheck-based tooling.

  * `--save-config` - Generates a configuration file based on command
  line options. See [Configuration Files](#configuration-files) for more
  information.

  * `--[no-]config` - Run Sobelow with or without configuration file. See [Configuration Files](#configuration-files)
  for more information.

  * `--mark-skip-all` - Mark displayed findings as skippable. The default
  requires a complete scan. Edit skips one application at a time without
  `--workspace` or a v2 baseline.

  * `--clear-skip` - Clear configuration created by `--mark-skip-all`.

  * `--legacy-skips` - Append to `.sobelow-skips` rather than rewriting it in
  sorted order. Only needed if you have tooling that relies on the file being
  append-only.

  * `--skip` - Ignore findings that have been marked for skipping. See [False Positives](#false-positives)
  for more information.

  * `--version` - Outputs the current version of Sobelow. This is useful for CI steps or integration with other tools like [Salus](https://github.com/coinbase/salus).

## Configuration Files
Sobelow allows users to save frequently used options in a
configuration file. For example, if you find yourself constantly
running:

    $ mix sobelow -i XSS.Raw,Traversal --verbose --exit Low

You can use the `--save-config` flag to create your `.sobelow-conf`
config file:

    $ mix sobelow -i XSS.Raw,Traversal --verbose --exit Low --save-config

This command will create the `.sobelow-conf` file at the root
of your application. You can edit this file directly to make
changes.

You can also run the command without any options:

    $ mix sobelow --save-config

when you first start out using this package - the generated configuration file
will be populated with the default values for each option. (This helps in
quickly incorporating this package into a pre-existing codebase.)

The `.sobelow-conf` file is automatically used if detected. CLI switches will
take precedence over options in the config file. You can also specify
`--no-config` to prevent any config file settings being used if needed.

## False Positives
Sobelow favors over-reporting versus under-reporting. As such,
you may find a number of false positives in a typical scan.
These findings may be individually ignored by adding a
`# sobelow_skip` comment, along with a list of modules, before
the function definition.

```elixir
# sobelow_skip ["Traversal"]
def vuln_func(...) do
  ...
end
```

The same syntax works for Phoenix router pipelines, which is
useful for configuration findings such as `Config.CSRF` and
`Config.Headers`:

```elixir
# sobelow_skip ["Config.Headers"]
pipeline :browser do
  ...
end
```

Listing the parent `Config` module skips every Config check on
that pipeline, in the same way that `-i Config` ignores the
whole group.

When integrating Sobelow into a new project, there can be a
large number of false positives. To mark all printed findings
as false positives, run sobelow with the `--mark-skip-all` flag.

Once you have tagged the appropriate findings, run
Sobelow with the `--skip` flag.

    $ mix sobelow --skip

While `# sobelow_skip` comments mark function- and pipeline-level
findings, the `--mark-skip-all` flag can be used to skip any
finding type.

## Modules
Findings categories are broken up into modules. These modules
can then be used to either ignore classes of findings (via the
`ignore` and `skip` options) or to get vulnerability details (via the
`details` option).

This list, and other helpful information, can be found on the
command line:

    $ mix help sobelow

## Usage Rules

Sobelow ships a [`usage-rules.md`](usage-rules.md) covering how to interpret
confidence levels, suppress false positives correctly, and wire the tool into CI.
It follows the [usage_rules](https://hex.pm/packages/usage_rules) convention, so
projects using an AI coding assistant can pull it into their agent's context:

    $ mix usage_rules.sync AGENTS.md sobelow

## Umbrella Apps

The `--workspace` option scans conventional
`apps/*/mix.exs` children in isolation and combines the results. It also
checks shared root configuration and dependency metadata. It reads a single
root `.sobelow-conf` unless given `--no-config`.

To use per-app configurations or the fallback engine, run each app
separately. A Mix alias in the umbrella's `mix.exs` can do this.

```elixir
defp aliases do
  [
    sobelow: ["cmd mix sobelow"]
  ]
end
```

The alias reads a `.sobelow-conf` from each child. Pass `--engine legacy`
explicitly when running the fallback.

## Development and Coverage

Run the tests and repository checks with:

```sh
mix test
MIX_ENV=test mix coveralls.html
mix test.all
MIX_ENV=prod mix escript.build
bash test/escript_smoke.sh
```

`mix coveralls.html` runs the full test suite, enforces the **98% line coverage
minimum**, and writes `cover/excoveralls.html`. CI uses this command on its newest
Elixir/OTP entry; other entries run `mix test`. `mix test.all` checks formatting,
compiler warnings, dependencies and Credo, and does not run the tests.

On Elixir 1.20 / OTP 29, run `mix deps.get` and then
`MIX_ENV=test mix plumbline.ci` to reproduce **Plumbline level 5 (Type checked)**.
CI requires Doctor and Dialyzer to pass alongside the 97% native coverage
floor, compile-connected cycle checks, public API contracts and scan decision
scenarios. See the
[contributor guide](https://github.com/sobelow/sobelow/blob/main/guides/README.md#plumbline-type-checked)
for focused commands and how CI protects the standard.

Coverage excludes the test harness, the deprecated documentation-only
`Misc.FilePath` module, and the fallback's developer-only `--diff` launcher.
The default compares the current scan directly without launching another Mix
project. Test discovery ignores fixture applications. The compiled application
paths exclude fixtures and benchmark scripts. Modules with no executable lines display as covered
without adding lines to the coverage total.

Production security checks, CLI handling and defensive error paths stay in the
coverage scope. VM termination cannot be measured in the parent test process, so
the escript smoke tests also verify strict source/template/inline-template errors,
failure and clean-scan exit thresholds, malformed config, and skip clearing in
separate processes. Older-runtime fallbacks and unreachable defensive branches
can leave a small gap on a single runtime; coverage does not imply every branch
or supported runtime has been exercised.

## Updates
The default engine and `Sobelow.scan/1` run offline. The legacy scanner
can check for updates and cache the time in `~/.sobelow/sobelow-vsn-check`.
Pass `--engine legacy --private` to skip both the check and the cache write.
Set `SOBELOW_HOME` to choose the cache directory for legacy scans.
