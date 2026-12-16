# Working on Sobelow

Start at the root of a trusted checkout and run `mix deps.get`. For the
test matrix, compatibility floor and contribution conventions, see
[AGENTS.md](../AGENTS.md).

## Choose a workflow

| Goal | Start here |
| --- | --- |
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

## Where new files belong

Keep shipped code under `lib/`. Put runnable integrations in `examples/`
and repository utilities in `tools/`. Integration tests live under
`test/integration/`, with sample inputs under `test/fixtures/` and shared
helpers under `test/support/`. Reserve `bench/` for performance measurements
and their reference data. Keep long-form explanations here and reproduction
commands beside the tool that runs them.
