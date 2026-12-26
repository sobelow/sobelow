# AGENTS.md

Guidance for AI coding agents (and new contributors) working **on** Sobelow.

If you are looking for how to *use* Sobelow in your own project, read
[`usage-rules.md`](usage-rules.md) instead.

## What this project is

Sobelow is a security-focused static analyser for Elixir and Phoenix. It parses
source to AST with `Code.string_to_quoted/2`, walks it with `Macro.prewalk/3`
looking for known-dangerous shapes, and reports findings with a confidence level.

Both command-line entry points default to `next`. Keep `--engine legacy` as the fallback.

- `mix sobelow` — the Mix task (`lib/mix/tasks/sobelow.ex`)
- an escript — same module, via `main/1`

`Sobelow.scan/1` runs the isolated engine directly. `Sobelow.run/0` retains
the legacy environment and named collectors. Test unflagged invocations and
the explicit fallback. See `guides/CUTOVER.md` for the qualification commands.

## Layout

```
lib/
  mix/tasks/sobelow.ex      CLI: option parsing, .sobelow-conf merge, dispatch
  sobelow.ex                Public facade, library scan API and legacy reporting options
  sobelow/
    scanner.ex              Legacy phases, worker lifecycle, output and exit status
    cli.ex                  Next CLI output, baseline creation and process exit
    request.ex, report.ex   Validated library input, coverage and CI decisions
    comparison.ex           Versioned evidence and suppression changes
    verification.ex         Host-owned task start, final check and handoff
    agent.ex, agent/        Shared tools, bounded views, stdio hosts and edit hooks
    scan/inputs.ex          Track reads and absent inputs during verification
    scan/scheduler.ex       Coalesce saved-file scans for editors and agents
    engine.ex, program.ex   Isolated orchestration, prepared files and rule inputs
    registry.ex             Canonical categories, aliases, inputs and argument indices
    workspace.ex            Conventional umbrella child discovery
    evidence.ex             Argument-specific confidence and its basis
    identity.ex, baseline.ex  Semantic IDs and explicit versioned reviews
    snapshot.ex             Caller-owned, content-keyed local artifacts
    incremental.ex          Opt-in dependency validation and function result reuse
    incremental/            Entry-file evidence and returned cache budget
    scan/cache.ex           Project-local storage shared by the two cache modes
    render/                 Legacy fields, machine formats and versioned JSON
    scan.ex                 Scan-local cache, settings, diagnostics and statistics
    scan/source_tree.ex     Source enumeration, cycle detection and unreadable paths
    scan/discovery.ex       File/module metadata and router selection
    skip_file.ex            Skip-file loading, sorting and persistence
    version_check.ex        Optional version notification, cache and HTTP boundary
    parse.ex                Compatible entry points for shared AST helpers
    parse/source.ex         Source loading, skip comments and parse diagnostics
    parse/metadata.ex       Definition/module metadata and pipeline skip association
    parse/calls.ex          Call matching, captures, pipes and indexed traversal
    parse/variables.ex      Tainted arguments, function parameters and locations
    parse/template.ex       EEx/HEEx expressions and render assignments
    print.ex                Human-readable output and confidence grading
    finding.ex              %Finding{} struct, fingerprints, legacy macro entry point
    finding/definition.ex   Macro shared by built-in checks
    finding_type.ex         Category definition macro
    finding_log.ex          Legacy collector and renderer adapters
    meta_log.ex             Template state
    fingerprint.ex          Skip-list state
    config.ex               Config-file category + config parsing helpers
    <category>.ex           Category module (XSS, SQL, Traversal, RCE, ...)
    <category>/<check>.ex   Individual check
test/
  support/scan_case.ex      End-to-end scan harness
  fixtures/apps/            Fixture applications scanned end to end
  fixtures/<check>/         Single-file fixtures for unit tests
  e2e/                      End-to-end tests
```

Checks continue to call `Sobelow.Parse`; its delegates preserve the existing
helper names, default arities and `Macro.prewalk` callbacks. Put new parsing
logic in the relevant internal module, and expose it through the facade when
checks need it. Keep original AST nodes and metadata intact during refactors,
since findings and skip fingerprints depend on them.

See the [contributor guide](guides/README.md) for the directory map.
Use `bench/` for performance measurements, `tools/` for repository
utilities and `examples/` for reference integrations. Run standalone
[test scripts](test/integration/README.md) from the checkout root after
building the production escript.

## Build and check

```sh
mix deps.get
mix test                # unit + e2e
mix test.all            # hex.audit, format, warnings-as-errors, unused deps, credo
mix coveralls           # coverage report
MIX_ENV=test mix plumbline.ci  # level 5 (Type checked) on Elixir 1.20 / OTP 29
```

CI runs the matrix in `.github/workflows/elixir.yml`. `mix credo --all --strict`
runs on **every** matrix entry and must be clean; formatting and
`--warnings-as-errors` are enforced on the newest Elixir only.

Use a full `mix deps.get` for [Plumbline Type checked](guides/README.md#plumbline-type-checked).
Keep both coverage checks green. ExCoveralls requires 98% and Plumbline
requires 97% using native coverage. Add docs and specs alongside functions
and give each struct a type. Resolve Dialyzer warnings and unused filters.
Preserve the approved contracts and `test/plumbline/standard.lock`. Do not
regenerate them to clear a failure.

The minimum supported Elixir is declared in `mix.exs` (`elixir: "~> 1.12"`). Do not
use syntax or stdlib functions newer than that floor without also raising it — that
is a breaking change for downstream users and belongs in its own PR.

## Adding a check

A check sets two attributes, calls `use Sobelow.Finding.Definition`, and
implements `findings/N` and a compatible `run/N` wrapper. This example follows
`lib/sobelow/traversal/send_file.ex`.

```elixir
defmodule Sobelow.Traversal.SendFile do
  @moduledoc """
  # Directory Traversal in `send_file`

  The CLI shows this prose with `mix sobelow -d Traversal.SendFile`.
  SARIF help joins lines within each paragraph with spaces.

  Send File checks can be ignored with the following command:

      $ mix sobelow -i Traversal.SendFile
  """
  @uid 21
  @finding_type "Traversal.SendFile: Directory Traversal in `send_file`"

  use Sobelow.Finding.Definition

  alias Sobelow.Parse.Flow

  @doc "Send findings about file responses to the legacy collector."
  @spec run(Macro.t(), map()) :: :ok
  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Macro.t(), map()) :: [Finding.t()]
  def findings(fun, meta_file) do
    confidence = if !meta_file.controller?, do: :low

    Finding.init(@finding_type, meta_file.filename, confidence)
    |> Finding.multi_from_def(fun, parse_def(fun), Flow.for_argument(meta_file, 2))
  end

  ## send_file(conn, status, file, offset \\ 0, length \\ :all)
  @doc "Find dynamic file paths in the third argument of `send_file`."
  @spec parse_def(Macro.t()) :: Finding.definition()
  def parse_def(fun) do
    # index 2 == the `file` argument
    Parse.get_fun_vars_and_meta(fun, 2, :send_file, :Conn)
  end
end
```

`use Sobelow.Finding.Definition` aliases `Finding`, `Parse`, `Print`, and `Utils`
and defines `details/0`, `id/0`, and `rule/0`. External checks can still call
`use Sobelow.Finding`. Built-in checks use the definition module to avoid
a compile-time dependency on the runtime scanner.

**Use the same inputs for `run/N` and `findings/N`.** The parent category
controls legacy invocation. Match its existing arity and the registered input
kind. Most function checks take a definition and metadata. TLS checks take
three arguments. XSS checks registered as `:render` implement both arities.
`findings/4` receives the definition, metadata, root and controller name
(or `nil` outside controllers). `findings/1` receives an external template's
metadata once, including `meta.ast`. Keep `run/4` and `run/1` as legacy
wrappers. The isolated engine expects a list of `%Sobelow.Finding{}` values.

The index passed to `Parse.get_fun_vars_and_meta/3,4` is the zero-based position of
the tainted argument in the function being flagged. Note the comment above
`parse_def/1` recording the signature — keep that habit, it is the only place the
index is explained.

**`@uid` must be unique across the whole project.** It becomes the SARIF rule id
(`SBLW` + zero-padded uid). Check existing uids before picking one:

```sh
grep -rh "@uid" lib/ | sort -n -k2
```

Keep `@finding_type` in the form `"<Module.Check>: <description>"`.
Rule help and the fallback for callers that provide only a type depend on
that prefix. Preserve stable names, UIDs and legacy aliases.

### Register the check

Add the check name to its ordered group in `Sobelow.Registry`. For example,
`{:SendFile, {:function, 2}}` belongs under `:Traversal`. Select its input
kind and use `{:function, index}` for a fixed zero-based argument position.
For checks that examine multiple positions, set `argument` on each finding.
Use `{:function, index, :project}` for a function check that also implements
`project_findings(files)`. Both engines invoke this phase once per selected
project with the eligible inputs. Reuse the cached AST and lexical index.
Return findings with the original site, scope, call and argument. Use
`identity_variable` if the display variable includes a changing line number.
Track the paths that support a decision separately so a new caller can
reopen a review without changing either historical skip hash.
The registry supplies category membership, lookups, CLI help and selection.
Add positive and negative controls to the migration fixtures and test the
check individually, in the full scan and with skips. If extending TLS option
matching, update the shared literal prefilter and test nested inputs.

The smoke suite builds a disposable scanner with three example checks from
`test/fixtures/extensions/checks.ex`. It edits only the registry in that copy. Run the
experiment independently after building the production escript with
`elixir -pa _build/prod/lib/jason/ebin test/integration/extensions.exs`. Keep those
checks out of the shipped registry. Existing rule names and IDs are pinned
independently of the number of new checks.

### Output formats

Keep `findings/N` independent of rendering, logging and process exits. Put
rule-specific data into `attributes`. `Sobelow.Render.Fields` maps it to the
historical JSON and text fields. `Sobelow.Render.Machine` owns JSON, SARIF,
GitHub annotations and quiet output. `Sobelow.Print` formats human output.
`Sobelow.Render.Structured` explicitly selects v2 fields. Keep raw source,
configuration values, snapshots and exception payloads out of that format.
Rewrite annotation locations only during rendering.

### Confidence

`Print.get_sev/2,3` grades a finding by whether the tainted variable is one of the
enclosing function's parameters (or `conn.params`), i.e. plausibly user-controlled.
`Finding.multi_from_def/3` calls it with the confidence you passed to
`Finding.init/3`:

- `nil` or `false` — grade it: `:high` if user-controlled, `:medium` otherwise
- an explicit atom (`:low`) — pin it, skipping the grading

The common idiom is to pin `:low` outside controllers and let it grade inside them.

The next engine applies `Sobelow.Evidence` to function results. The default
`confidence_policy/1` returns `:infer`, allowing a request path to promote a
finding. A rule can override it to return `:ceiling` when context caps
confidence, as in `XSS.SendResp`, or `:rule` when it grades a separate condition, as
in `Misc.BinToTerm`. Both keep the observed path. An ambiguous call owner
still limits confidence. Test the basis, argument, confidence, available
paths and CI decision separately. Rendering must preserve each decision.

Sobelow deliberately over-reports; when unsure, emit a low-confidence finding
rather than nothing.

## Robustness rules

These are the invariants the crash-class bug fixes established. Preserve them.

- **A single bad file must never abort a scan.** `Parse.ast/1` returns `{}` for
  unparseable sources, and `Parse.get_meta_template_funs/1` returns empty metadata
  for unparseable templates — unless `--strict` is set, which is the only mode
  allowed to `System.halt/1` on a parse failure.
- **Never `System.halt/1` from a check.** Only the CLI layer and `--strict` may halt.
- **Never fail a scan over auxiliary state.** A corrupt version-check cache, an
  unwritable `~/.sobelow`, or a missing `deps/` directory must degrade quietly.
  A security tool that exits 0 without scanning is worse than one that reports
  nothing at all.
- **Prefer total functions over pattern matches that assume success.** Several past
  bugs were `{a, b} = some_call()` where `some_call()` had a scalar fallback.

The library never halts, mutates application settings or writes files. Record
diagnostics in the scan and let `Report` evaluate strictness. Rebuild links
and policy on every invocation. Snapshots hold only successful file-local
artifacts. Bump their schema when the shape or meaning changes.

In incremental mode, track all cross-file reads, including failed lookups.
Keep definition resolution behind `Flow.Index` and template access behind
the metadata callback. A new input to a built-in function rule needs a
corresponding cache dependency or a full evaluation. Bump the incremental
schema when the cache contract changes. Test an edit and its reversal against
fresh scans. Keep results before historical skips and review decisions.

The cross-file ETF check rebuilds reachability from the eligible definitions
on every scan. Keep its call edges consistent with the value evaluator,
including pipes, imports, variable receivers and omitted arguments. Only
skip terminal work when neither the arguments and bindings in scope nor
the remaining code can supply a decoded value. Preserve input
transformations used by downstream calls.
Test limit diagnostics under both the default and explicit budgets.

## Agent integrations

Route scanner filesystem lookups through `Sobelow.Scan.Inputs` and source
reads through `Scan.source/1`. Verification records lookups, including misses,
to reject stale results. Keep agent responses allowlisted and test that
neither trace expressions nor private review text escape. A task start
captures existing findings without approving them.
Every registered check needs a remediation, a limitation and a behavior
test in `Sobelow.Agent.Guidance`. Keep this text independent of source
expressions, suppressions and project-specific review data.
Source discovery may inspect a direct, in-root link for an unselected
regular file. Selected sources, explicit reads and directories still use
the full path checks. Test both permission to start and handoff freshness.

Use the optional agent cache only for feedback. Keep task boundaries and
`sobelow_verify` fresh. Run `python3 -B -m test.integration.agent.smoke` after building
the production escript to replay the same edits through each adapter.
Run `python3 -B -m test.integration.agent.assistant_smoke` for client
configurations. The newest Elixir job also runs the [review and Phoenix
checks](test/integration/README.md#offline-replay). The optional
[model trials](tools/evaluation/README.md) use synthetic fixtures only.
A model is never required for CI.

## Fingerprints and skips

`Finding.fingerprint/1` uses `Scan.relative_filename/1` for the path and
restores historical HEEx columns for the source node. It encodes
`:erlang.phash2([type, source, relative_filename, vuln_line_no])` as an
uppercase hexadecimal string for `.sobelow-skips`.

**Changing any component changes the fingerprint**, which silently invalidates
users' committed skip files and resurfaces findings they had triaged away. If a
change moves reported line numbers, say so explicitly in the CHANGELOG. There is a
`legacy_fingerprint` (md5) kept for backwards compatibility with older skip files —
follow that precedent rather than breaking people.

`Sobelow.Identity` adds a separate v2 key. Keep the inputs to both historical
hashes untouched. Exercise path relocation, duplicates and argument identity
when changing review behavior.

## Tests

- End-to-end: `use Sobelow.ScanCase`, then `scan("<fixture app>")` returns the
  decoded JSON report. Helpers: `findings/1`, `finding_modules/1`,
  `findings_for/2`, `scan_io/2` for raw stdout/stderr, `temp_fixture_file/3` for
  files that must not be committed in a broken state.
- The shared fixture harness runs the isolated scan before the fallback can
  write skips. It compares occurrences, hashes, paths and JSON, and checks
  the evidence for changed grades. For an intentional difference, use
  `Sobelow.scan/1` and an explicit fallback invocation and assert the delta.
- These tests must be `async: false` — the scan pipeline uses named processes and
  application env. Isolated scans also have a concurrent-request stress test.
  Run the standalone smoke script separately because some ExUnit cases
  temporarily add files under the shared fixture roots.
- Unit: single-file fixtures under `test/fixtures/<check>/` exercising the check's
  parsing helpers directly. See `test/config/csrf_test.exs`.

`mix format` covers `test/**`, so a fixture that is *meant* to be syntactically
invalid must be written at runtime with `temp_fixture_file/3`, not committed.

Do not name a fixture `*_test.exs` — ExUnit will load it as a test file.

## Conventions

- Run `mix format` before committing; CI enforces it.
- Internal modules are `@moduledoc false`. A check's `@moduledoc` is user-facing
  documentation printed by `-d` — write it for a developer triaging a finding.
- Test-only public functions get `@doc false`.
- Keep the public API additive. Sobelow is depended on widely enough that renaming
  or removing a check, a CLI flag, or a finding type is a breaking change.
