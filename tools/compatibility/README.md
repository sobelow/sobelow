# Compatibility checks

Run these commands from the root of a trusted Sobelow checkout. Start
with `mix deps.get`. Compare the same inputs, rule selection and exit
policy in two independent builds. Keep reports and diagnostics private.

## Qualify a project

Run the [local check](qualify.exs) from the trusted scanner checkout, once
per Mix root. Stop writers until it exits. Use `--workspace` for a conventional
umbrella. The script never builds or edits the target.

```sh
MIX_ENV=prod mix escript.build
elixir -pa _build/prod/lib/jason/ebin -pa _build/prod/lib/sobelow/ebin \
  tools/compatibility/qualify.exs --root test/fixtures/apps/quality \
  --max-cache-bytes 16777216 --timeout-ms 120000
```

It requires a complete starting scan, compares cold and warm feedback
with that start, runs a fresh final check and confirms freshness. Exit 0
requires matching comparison results and CI decisions, a cache within
budget and a passing host decision. Exit 2 blocks qualification. Review
coverage, diagnostic counts, checks reused, evictions and elapsed time.
Zero reused checks means the run did not demonstrate a cache hit.
`vm_bytes` samples BEAM memory after a phase. Use a process monitor for
peak resident memory. The cache defaults to 16 MiB in this experiment.

Repeat with `--max-cache-bytes 0` for fresh feedback or with explicit
[analysis limits](../../AGENT_INTEGRATION.md#analysis-limits) to evaluate
a budget on the same tree. Keep the measurements private. The script
prints aggregate JSON lines and omits paths, source and finding records.
Use the [integration tests](../../test/integration/README.md#offline-replay)
to check edits on disposable inputs.

## Compare scanner builds

Build the production escript with `MIX_ENV=prod mix escript.build`. Set
`REFERENCE` to the path of a separate trusted escript that supports JSON v2.

```sh
elixir -pa '_build/prod/lib/*/ebin' tools/compatibility/compare.exs \
  --reference "$REFERENCE" --candidate ./sobelow --fail-on-change --strict \
  test/fixtures/apps/basic
```

The driver passes `--private --no-config`, records both executable digests
and compares JSON, SARIF results, v2 decisions, diagnostics, evidence,
suppressions and process exits. It preserves duplicate occurrences.
Use `--only`, `--skip`, `--no-router`, `--include-scripts`, `--include-mix-tasks`,
`--threshold` and `--exit` to mirror the options under review. Use `--out PATH`
to save the comparison. Check umbrella children as separate roots.

| Exit | Meaning |
| --- | --- |
| 0 | Complete reports, with no change when `--fail-on-change` was supplied |
| 1 | A complete comparison found changes with `--fail-on-change` |
| 2 | Missing, incomplete or inconsistent reports, or no independent executable |

## Replay the historical fixtures

Use a checkout containing [v0.20.0 at `075df40`](https://github.com/sobelow/sobelow/blob/075df40d543126ccd01ff7cf50269f4fa9d19bca/guides/CUTOVER.md),
Git, tar, Python 3.9 or newer and Elixir 1.20.5 with OTP 29. The pinned
reference runs the default scanner from that release.

```sh
bash tools/compatibility/evolution.sh
python3 tools/compatibility/historical.py
```

- [The escript comparison](evolution.sh) builds both scanners in temporary
  directories and checks 47 rules, 48 occurrences and 18 traces. It reads
  skip files and v2 reviews in both directions, exercises 3,840 field cases
  and compares SARIF results against [19 independent labels](../../test/support/quality_cases.exs).
- [The fixture replay](historical.py) adds one hook to the archived test
  harness. For each captured request, a separate VM loads the candidate
  build and reads the same paths and bytes before the fixture changes.
  It compares all report fields except statistics and the snapshot. The
  [recorder](historical.ex) also compares all eight renderers, decoding
  JSON and SARIF before hashing. The v0.20.0 suite exercises 878 such requests
  across 803 complete, 21 partial and 54 empty reports.

See [rule evolution](../../guides/EVOLUTION.md) for the labeled examples,
[the integration suite](../../test/integration/README.md) for packaged CLI
checks and [the engine guide](../../guides/ENGINE.md) for the scan phases.

## Replay public source layouts

```sh
cache=$(mktemp -d)
python3 tools/compatibility/corpus.py --cache "$cache" > "$cache/first.tsv"
python3 tools/compatibility/corpus.py --cache "$cache" --offline > "$cache/replay.tsv"
diff -u bench/results/corpus.tsv "$cache/first.tsv"
diff -u "$cache/first.tsv" "$cache/replay.tsv"
```

The first run fetches missing Git objects for the 17 revisions in
[the manifest](corpus.lock). Supply an existing cache with `--offline` to
avoid network access. Use `--group initial` or `--group holdout` for a subset.

Each build replaces the registry in a temporary scanner with two inert
[input probes](layout_probe.ex). The [driver](corpus.exs) checks that
inventory before reading inputs. It copies regular source blobs as data
and never runs target projects. It compares input locations and digests,
discovery counts, CLI output, fresh reports and snapshot reuse. The
[recorded TSV](../../bench/results/corpus.tsv) contains aggregate counts.
This exercise measures discovery and parsing only.
