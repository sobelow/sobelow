# Testing rule and analysis changes

Use the [compatibility tools](../tools/compatibility/README.md) to compare
the current checkout with the default scanner from v0.20.0. The
[original comparison](https://github.com/sobelow/sobelow/blob/075df40d543126ccd01ff7cf50269f4fa9d19bca/guides/EVOLUTION.md)
records the earlier experiments with the two engines.

## Add a check

[The test](../test/integration/extensions.exs) copies the scanner into a temporary directory,
adds [three checks](../test/fixtures/extensions/checks.ex) and inserts one row per check in
`Sobelow.Registry`. The shipped registry still has 47 checks.

| Change | What has to work |
| --- | --- |
| Function | Find the second argument of a piped call in a helper, trace it from a controller, honor an inline skip and decide the exit status. Keep a medium grade for preview mode even with a request path. |
| Rendering | Hand a second check the controller and complete EEx and HEEx expressions even in templates without `raw`. Ignore a fixed literal. |
| Router | Run on the selected pipeline. Omit the rule when there is no router. |
| Combined | Support selection and category exclusions, with SARIF rule IDs, help, locations and fingerprints. |

The disposable scanner uses the same `findings/N` callbacks as the built-in
checks. The test compares its results with a separately compiled example
package using an unmodified scanner. See the [rule pack guide](../RULE_PACKS.md)
for that API.

## Improve a shared analysis

The [19 labeled sites](../test/fixtures/apps/quality/lib) describe which
arguments have a known request path, which have fixed values, where the
model should abstain and which calls should stay clean. The [scorer](../test/support/quality_cases.exs)
reads the labels and SARIF independently. It checks multiplicity, the request
origin, destination and argument. It rejects incomplete scans. The
[engine test](../test/e2e/refinement_test.exs) also checks exact confidence,
evidence basis, paths, individual selection, snapshot replay and skip hashes.

The fixture has seven high-confidence request paths, eight other findings
and four clean controls. The comparison checks both builds against the labels
and requires their SARIF results to match.

[The field selection change](https://github.com/sobelow/sobelow/commit/f42b0c32d78dc8e61b5bca84a3692fafae368751)
touched three production modules, all under `Parse.Flow`. A resolved
`Map.fetch!/2` with a known key now follows the selected field. The model
distinguishes a known absence in a literal map from a field it has never
modeled on a connection. The checks themselves were unchanged. The corpus
exercises `Traversal.FileModule`, `Traversal.SendFile`, `SQL.Query` and
`XSS.HTML`. Three findings on fixed arguments remained visible at low
confidence. Four unresolved cases and the unreachable helper remained
visible at medium confidence.

### Vary one feature at a time

After implementing the refinement, we generated [1,152 more cases](../test/integration/field_matrix.exs)
from a fixed grid. It combines three key types, four spellings of `Map`
(including imported and aliased calls), direct and piped calls, with and
without a projection helper, six field scenarios and four rules. Each case
checks the individual rule, argument, grade, evidence type and path endpoints.
The labels were fixed before the first run of this grid.

| Scenarios | Sites | Initial `next` | Current `next` |
| --- | ---: | --- | --- |
| Selected input or overwritten with input | 384 | Unresolved | High with path |
| Fixed sibling or overwritten with literal | 384 | Unresolved | Low with literal evidence |
| Unknown key or missing field | 384 | Unresolved | Medium without a path |

The smoke suite checks every case and a digest of all 1,152 file and ID
pairs captured from `65303a5` on OTP 29. The compatibility script also
checks the full findings against the v0.20.0 default scanner.
These are variations of six examples. They measure consistency under small
edits and cannot establish accuracy across projects.

## Filtering request maps

The [fixture](../test/fixtures/apps/field_selection/lib) sends controller
parameters, event payloads and URL parameters through the same `Fields.path/1`
helper. It reads `"path"` with a fixed default. The LiveView also assigns the
result to the socket and renders a separate title from the same event.
The [labels](../test/e2e/field_selection_test.exs) specify each call, argument,
origin, trace and grade. The variants change only the filter in the helper.

The scanner at `187f7ce` could trace the title. It left the other four sites
unresolved. Both filters now give the following results against the
[five original reviews](../test/fixtures/compatibility/187f7ce_field_reviews.json).

| Helper case | Controller download | Event read | URL read | Rendered path | Reviews reopened |
| --- | --- | --- | --- | --- | ---: |
| Keep the path | High, traced | High, traced | Low, traced | Low, event trace | 4 |
| Exclude the path | Low, fixed | Low, fixed | Low, fixed | Low, no trace | 3 |
| Runtime keys | Medium, unresolved | Low, unresolved | Low, unresolved | Low, no trace | 0 |

Only the first case changed the exit under `--exit high`, from 0 to 1.
All five locations and both skip hashes stayed the same. The title retained
its trace and review. Its old inline event ID lacked the checked argument
and call descriptor. The [review alias](ENGINE.md#review-identity-and-isolation)
links that ID to the new one. The other four IDs stayed the same.

The [generated comparison](../test/integration/field_matrix.exs) uses four rules, three key
types, four spellings of `Map`, direct and piped calls and 14 scenarios per
operation. These include duplicate keys, explicit overwrites, empty lists,
unmodeled maps and lists with a dynamic element. The earlier build graded
all 2,688 sites medium with unresolved evidence. Each site kept its location,
both skip hashes and v2 ID. Neither build reported analysis limits on this grid.

| Operation | High with path | Low with literal | Medium unresolved |
| --- | ---: | ---: | ---: |
| `Map.take/2` | 384 | 672 | 288 |
| `Map.drop/2` | 480 | 576 | 288 |

An empty key list accounts for the 96-site difference. Taking no keys
selects the default and dropping no keys preserves the input. Separately,
the shared helper with 127 distinct keys plus a duplicate fit the field
budget. At 128 distinct keys the new build reported one field limit per
entry point, kept all five findings and exited 2 under `--strict`. The old
build did no field filtering and reported no limit.

Elapsed times in milliseconds for 11 repetitions of the original comparison
on Elixir 1.20.5 and OTP 29 with four schedulers. Each cell shows the median
and range for 1,344 files. The candidate ran first in each pair.

| Filter | `187f7ce` | With field tracking |
| --- | ---: | ---: |
| `Map.take/2` | 847 (799–1,648) | 970 (805–1,448) |
| `Map.drop/2` | 859 (797–1,357) | 939 (847–1,687) |

The timer includes VM startup, scanning and writing JSON with the extra
paths. Fixture generation and decoding are outside the timer. Both medians
increased and the ranges overlap. These synthetic runs cannot isolate
analysis cost or predict performance on an application.

To check the current build against the labels and the v0.20.0 default, run

```sh
mix deps.get
mix test test/e2e/field_selection_test.exs test/flow_analysis_test.exs
bash tools/compatibility/evolution.sh
```

## Use the result outside the scanner

The [saved review file](../test/fixtures/compatibility/65303a5_reviews.json)
was exported by `65303a5` on the same synthetic input. That build matched
all 15 reviews and exited 0 with `--exit high`. The current scan kept all
15 IDs and both historical hashes on this runtime. Eight reviews still
applied. Four gained a trace, two resolved to literals and one lost its
trace. The seven changed findings became visible and the exit changed to 1.

```sh
MIX_ENV=prod mix escript.build
baseline="$PWD/test/fixtures/compatibility/65303a5_reviews.json"
report=$(mktemp)
code=0
./sobelow --engine next --private --no-config --no-router \
  --root test/fixtures/apps/quality --baseline "$baseline" \
  --format json-v2 --exit high > "$report" || code=$?
test "$code" -eq 1
elixir -pa _build/prod/lib/jason/ebin tools/review/review.exs "$baseline" "$report"
rm "$report"
```

[The queue example](../tools/review/review.exs) reads just the two JSON documents with
Jason. It shows both evidence types and confidence levels, puts newly
traced paths first and excludes source text and review notes. It refuses
partial scans, filtered reports, unexamined reviews or missing changed
rows. It expects the actual baseline used for that scan.
It cannot authenticate a review file or evaluate the underlying code.

To distinguish changes introduced by a pull request from reviews that
had already reopened, [compare base and head reports](REVIEW.md) with
`tools/review/review.exs --markdown`.

Replaying the original review file uncovered a runtime-dependent ordering of
call descriptor fields. The v2 key now uses a fixed field order. The same
fixture runs across the CI matrix. Adding display metadata leaves IDs
alone. A change in evidence still requires review. Earlier draft IDs created
with a different key order can appear stale. Historical skip files continue
to use their original inputs and remain sensitive to parser metadata.

## Evaluating future changes

- For a new rule, record which existing production files change and why.
  Exercise positive and clean controls, individual and combined selection,
  skips, evidence, rendering and exits. A registration alone cannot establish
  that a rule ran.
- For a new analysis feature, label expected positive, negative and uncertain
  cases before tuning. Compare with a frozen build. Account for changed
  evidence, missing findings, review IDs, incomplete coverage and CI outcomes.
- For a new integration, use the public report first. Identify missing fields
  and ambiguous semantics before adding dependencies on internal ASTs or
  scanner state.

These examples guided development. They cannot estimate accuracy on unseen
projects. The [public replay](../tools/compatibility/README.md#replay-public-source-layouts) tests
source handling with inert probes. It has no labels for detection accuracy.

To measure accuracy, use independently labeled, authorized projects held
out from development. Have reviewers classify gained and lost findings,
confidence changes and reopened reviews. Record useful explanations, time
to triage and unresolved cases by rule. Evaluate build time, elapsed scan
time and memory separately.
