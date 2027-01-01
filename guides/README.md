# Working on Sobelow

Start at the root of a trusted checkout and run `mix deps.get`. For the
test matrix, compatibility floor and contribution conventions, see
[AGENTS.md](../AGENTS.md).

## Choose a workflow

| Goal | Start here |
| --- | --- |
| Reproduce the code quality gate or diagnose a failed contract | [Plumbline Type checked](#plumbline-type-checked) |
| Understand scan phases, evidence, review identity and reuse | [Engine design](ENGINE.md) |
| Migrate to the default engine or check the fallback | [Migration guide](CUTOVER.md) and [comparison results](COMPARISON.md) |
| Compare scanner builds or replay earlier revisions | [Compatibility tools](../tools/compatibility/README.md) |
| Develop a check and compare its results | [Rule evolution](EVOLUTION.md) and [run the example rule pack](../RULE_PACKS.md#experiment-and-compatibility) |
| Compare two JSON v2 reports for a pull request | [Local review](REVIEW.md) |
| Run tests that launch a separate process | [Integration tests](../test/integration/README.md) |
| Measure performance on repeatable workloads | [Benchmarks](../bench/README.md) |
| Configure editor diagnostics | [Editor guide](../EDITOR.md) |
| Verify a coding task | [Agent integration](../AGENT_INTEGRATION.md) |
| Launch a CLI assistant with automatic verification | [Connect an assistant](../AGENT_INTEGRATION.md#connect-an-assistant) and [runner source](../examples/agent/runner.py) |
| Check feedback and fresh verification on a project | [Project qualification](../tools/compatibility/README.md#qualify-a-project) |
| Compare local models on synthetic edits | [Agent evaluation](../tools/evaluation/README.md) |

## Windows path checks

The [Windows job](../.github/workflows/elixir.yml) runs focused tests on
Elixir 1.20 and OTP 29. It exercises both CLI engines, real hard links and
symlinks, junction loops, skips, baselines and workspace destinations.
Add `@tag :windows` to individual cases in mixed-platform test files and
include the file in the job's `mix test --only windows` command. The full
Linux matrix still runs all portable cases.

## Plumbline Type checked

Use Elixir 1.20 and OTP 29. Fetch all dependencies so the unused-lock check
can see the development tools. Run the full assessment after focused edits.

```sh
mix deps.get --check-locked
MIX_ENV=test mix plumbline.behavior --scenario exact_match
MIX_ENV=test mix plumbline --only api
MIX_ENV=test mix doctor --config-file deps/plumbline/priv/doctor.exs --failed --raise
MIX_ENV=test mix dialyzer --list-unused-filters
MIX_ENV=test mix plumbline.ci
MIX_ENV=test mix plumbline --report
```

The [CI job](../.github/workflows/elixir.yml) requires **level 5 (Type checked)**
on pull requests and pushes to `main`. Both the protected level in the lock
and the level measured against the current checkout must reach level 5.

- **Build and Readable** require a clean build, formatting, no unused lock
  entries, no compile-connected cycles, strict Credo and Plumbline's Credo checks.
- **Tested** requires passing tests and at least 97% native line coverage.
  The matrix separately enforces 98% with ExCoveralls.
- **Documented** requires Doctor's full module documentation, function
  documentation, typespec and struct type checks. Add docs and specs with
  new functions. Check links in public types with `MIX_ENV=dev mix docs --warnings-as-errors`.
- **Type checked** requires Dialyzer to pass with no unused warning filters.
  The first run builds a persistent lookup table for the toolchain and dependencies.

[Project checks](../.plumbline.exs) also verify usage rules, the public API
of `Sobelow.Report`, `Sobelow.Rule` and `Sobelow.RulePack`, and all five
[scan decision scenarios](../test/plumbline/standard.exs). The rule migration
suite must pass its clean, findings and rendering cases individually.
Older Elixir versions still run the decision and migration tests with
`mix test`.

CI compares [the lock](../test/plumbline/standard.lock) with a copy from
the PR base or the previous `main` commit via `PLUMBLINE_BASE_LOCK`. It
rejects weakened requirements and changes to protected digests. To strengthen
a decision scenario, add a test under `test/contracts/strength/` with the
same `obligation` and `scenario` tags. Leave the primary proof intact.
For an intentional contract change, arrange a reviewed transition with
maintainers. Editing the lock alongside the contract will still fail CI.
Use `MIX_ENV=test mix plumbline.lock --through type_checked` to preview the lock
without writing it.

## Where new files belong

Keep shipped code under `lib/`. Put runnable integrations in `examples/`
and repository utilities in `tools/`. Integration tests live under
`test/integration/`, with sample inputs under `test/fixtures/` and shared
helpers under `test/support/`. Reserve `bench/` for performance measurements
and their reference data. Keep long-form explanations here and reproduction
commands beside the tool that runs them.
