# Changing the default engine

The Mix task and escript use `next` when no engine is specified. The
library entry point is `Sobelow.scan/1`. The old `Sobelow.run/0` and
`run/N` check callbacks remain available. The fallback shares fixes to
discovery, parsing and rules, so the comparison also builds the original
scanner at `e1b5b89` and the updated `main` at `a83fb57`. The latter includes
the propagation, ETF handoff and LiveView URL changes from #86, #85 and #90.

## Upgrading a CI job

1. Record the current command, result, exit code and scanner version.
   Keep the previous executable and use the same immutable project root
   for both runs. Retain the original skip file. Compare the same format,
   selection and exit settings first. [The comparison driver](../tools/compatibility/README.md#compare-the-engines)
   can compare a frozen executable with this checkout.
2. Move any `out:` value in `.sobelow-conf` to an explicit `--out PATH`
   on each invocation. `--save-config` leaves it out. Review any rejected
   names in `--ignore` and `--only`. The default runs offline. `--diff`
   compares the current report with a saved file in the same process.
3. Inspect `--format json-v2` for coverage, diagnostics, confidence, paths,
   suppressions and the CI decision. `--threshold` only changes what is
   displayed. `--exit` considers all unsuppressed findings and returns 1
   if any reach the requested level. A strict partial scan returns 2 with
   the available results. Empty and failed scans return 2. A non-strict
   partial scan can return 0. Use `--strict` to require complete coverage.
4. Check newly covered code and each changed grade, location, hash or
   exit decision. In particular, helper paths can change confidence.
   `--include-scripts` includes top-level expressions. Templates in both
   `web` and `lib` and protocol implementations beside ordinary modules
   can introduce results. A nested implementation can remove a duplicate
   previously attributed to its enclosing function. Direct Phoenix declarations
   can change confidence. Quoted setup in a helper does not make that helper
   a controller. Unreadable directories, missing explicit routers
   and analysis limits now appear in the coverage decision. SARIF marks
   an incomplete invocation unsuccessful. Editor formats can change order.
5. Keep `--skip` for existing annotations and `.sobelow-skips`. Edit
   historical skips one project at a time. `--mark-skip-all` requires a
   complete scan and writes displayed findings. Review new occurrences
   before marking anything. [V2 reviews](ENGINE.md#review-identity-and-isolation)
   are optional and separate. A changed explanation can reopen a review.

For a fallback, add `--engine legacy --private` to the previous command.
Use an individual application and an existing format such as `json`.
Remove `--workspace`, `--format json-v2`, v2 review options and the ETF
overrides `--etf-depth`, `--etf-clauses`, `--etf-evaluations` and
`--etf-branches`. The fallback uses fixed budgets. To reproduce the
behavior before the shared fixes, use the saved executable. Avoid
switching policy or rewriting skips while investigating a difference.

## Evidence for this change

| Check | Required result |
| --- | --- |
| [Merged main](COMPARISON.md#merged-main) | The [current replay](COMPARISON.md#current-replay) retains all 3,623 original occurrences, both skip hashes and all 116 existing traces across 564 scans. Two of 378 JSON reports change. The controller path raises one grade from low to high. Both engines resolve one more decoder through a literal default. |
| [Project findings](../test/e2e/project_check_test.exs) | One finding per decoder, with unskipped callers retained. Moving a caller keeps a review. Adding a caller reopens it. A partial analysis preserves completed findings and exits 2 under `--strict`. |
| [Historical fixtures](COMPARISON.md#historical-fixtures) | Across 483 completed fixture scans, all 3,495 occurrences retain their locations and both skip hashes. Confidence changed on 27. The current shared harness compares both branch engines on every fixture invocation. |
| [Packaged commands](../test/integration/cutover.exs) | All 47 occurrences from the frozen all-rules fixture with literal dependency versions keep their SARIF results, including locations and fingerprints. Both branch engines report one additional `Config.Headers` at `lib/router.ex:4`. The default retains the five original traces and adds 13. |
| Historical suppressions | The frozen skip file leaves only that new result. Both branch commands write the same file for all 48 occurrences across 47 rules. Each reads the other's skips, and all three read the old MD5 format. |
| [Rule evolution](EVOLUTION.md) | Three temporary checks cover function, rendering and router inputs. All seven labeled request paths have a high-confidence trace, none of eight other review sites is high, and four clean controls stay clean. A shared change reopens exactly seven reviews. The generated field checks cover 1,152 variations. |
| [Public layouts](../bench/results/corpus.tsv) | All 17 pinned projects complete. Both branch engines retain every original definition location and agree with the independent syntax walk. The default adds only the two expected top-level script bodies. The CLI, library and reused inputs agree on the probe results. |
| [Generated workloads](../bench/scanner/README.md#measure-generated-workloads) | At `60bde2b` on Elixir 1.20.5 and OTP 29, the fallback matched the frozen contracts across seven workloads and three formats. Reused inputs matched fresh `next` reports. See the [replay instructions](COMPARISON.md#replay-the-saved-contracts) for newer builds. |

The [17 revisions](../tools/compatibility/corpus.lock) include Phoenix, LiveView, Ecto, Ash,
Livebook, Hex and Plausible. They supplied 3,356 selected inputs, including
257 HTML templates, 538 scripts and 25 configuration files. The independent
walk counted 41,554 `def` and `defp` sites including clauses and protocol
declarations. The first twelve projects exposed 301 missing definition
sites in mixed files and a limit reached by four independent field choices.
The five remaining projects first ran after those fixes.

[Original discovery](../tools/compatibility/frozen_layout.exs) on `e1b5b89` contributed 41,230
definition locations. Both branch engines kept every one and added 322
implementation definitions and two protocol declarations. One enclosing
function changed because a nested implementation now has its own scope.
All 257 template and 25 selected configuration digests matched.

The independent check caught 25 unintended controller assignments in
three projects. Their web helpers returned quoted setup for other modules.
Both branch engines agreed on the incorrect role. After the fix those
inputs matched the original. A [controlled test](../test/e2e/dynamic_inputs_test.exs)
pairs a helper with a direct controller and checks confidence and request
evidence. A second test verifies that a nested implementation reports its
own call once and accepts both historical skip formats.

The [public replay](../tools/compatibility/README.md#replay-public-source-layouts) runs only
discovery and parsing on the frozen code and two inert probes in a temporary
branch build. It tests coverage, dispatch, hashing and report stability.
No target is compiled or run. Detection and confidence checks use controlled
fixtures. The small labeled set cannot estimate accuracy on production
applications.
[Measurements](COMPARISON.md) separate fresh escript launches from
in-process workloads. Both branch engines share performance improvements.
The fallback has lower median times on most generated cases.

## Reproduce

Use a trusted checkout with full branch history. The frozen and extension
builds need that history. The historical fixture and public layout replays
use Git, tar, Python 3.9 or later and Elixir 1.20. Run from the repository
root.

```sh
mix deps.get
MIX_ENV=test mix test.all
MIX_ENV=test mix coveralls.html
MIX_ENV=prod mix escript.build
bash test/escript_smoke.sh
MIX_ENV=dev mix docs --warnings-as-errors
python3 tools/compatibility/historical.py
python3 tools/compatibility/historical.py --main
bash tools/compatibility/evolution.sh
cache=$(mktemp -d)
python3 tools/compatibility/corpus.py --cache "$cache" > "$cache/actual.tsv"
diff -u bench/results/corpus.tsv "$cache/actual.tsv"
```

The matrix smoke test exercises both packaged branch engines. The
historical build and public replay run separately. Add `--offline` to
reuse a populated Git object cache. Use [the generated matrix instructions](../bench/scanner/README.md#measure-generated-workloads)
for the larger workloads. Investigate missing occurrences, unaccounted
coverage, changed hashes, unstable replay or unexpected policy differences
before relying on a new build.
