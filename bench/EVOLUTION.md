# Can we improve Sobelow without changing the whole scanner?

One shared analysis change improved explanations across four checks and
reopened exactly the seven reviews whose evidence changed. The [cutover
checks](CUTOVER.md) extend this experiment to the default CLI, old skip
files and source layouts from open-source projects.

## Reproduce the comparison

Use a trusted checkout with the history of this branch. The command uses the
locked dependencies and temporary production builds. It writes a JSON score
to stdout and build and test progress to stderr.

```sh
mix deps.get
bash bench/evolution.sh
```

[The script](evolution.sh) builds the frozen scanner at `e1b5b89`, the
rebased draft at `72dc5d1` and the current checkout. It pins the draft by
its Git tree so a rebase merge that preserves its contents can replay it.
The original draft `65303a5` supplied the historical IDs and reviews below.
The rebased draft reproduces those IDs and the same labeled results.
The script captures the unmodified results before patching the temporary
base. Both engines at `562e671` reproduced the [recorded scores](results/evolution-elixir-1.20.5-otp-29.json)
on Elixir 1.20.5 and OTP 29. Timing is a
[separate comparison](COMPARISON.md).

## Add a check

[The test](extension_test.exs) copies the scanner into a temporary directory,
adds [three checks](extensions.ex) and inserts one row per check in
`Sobelow.Registry`. The shipped registry still has 47 checks.

| Change | What has to work |
| --- | --- |
| Function | Find the second argument of a piped call in a helper, trace it from a controller, honor an inline skip and decide the exit status. Keep a medium grade for preview mode even with a request path. |
| Rendering | Hand a second check the controller and complete EEx and HEEx expressions even in templates without `raw`. Ignore a fixed literal. |
| Router | Run on the selected pipeline. Omit the rule when there is no router. |
| Combined | Support selection and category exclusions in both engines, with SARIF rule IDs, help, locations and fingerprints. |

**Cost of the same function check.** The [base patch](base-probe.patch)
uses the original rule API. After adding the check and editing the category,
lookup and CLI help, it reported the right call but supplied no path. A fourth
edit to the flow evaluator indexed the second argument. With that edit,
the entire SARIF result matched `next`, including the four-step path. Both
honored the skip. On `next`, the rule and its one registration were enough.
This counts edits to existing files. We did not measure developer time.

**What the exercise exposed.** Only one of the seven current extension tests
passed when run against `65303a5`. The dispatchers assumed a single rendering
check, router filtering listed individual checks, and generic grading could
overwrite a check's decision. Those problems led to [input-based dispatch](../lib/sobelow/program.ex),
router selection by registered input and [per-finding confidence policies](../lib/sobelow/evidence.ex).
All seven run in the escript smoke suite. The optional base comparison adds
an eighth test. A new input kind, language or category can still require
changes to discovery, planning and legacy dispatch. This is a source-level
extension test. Sobelow does not load third-party checks from scanned projects.

## Improve a shared analysis

The [19 labeled sites](../test/fixtures/apps/quality/lib) describe which
arguments have a known request path, which have fixed values, where the
model should abstain and which calls should stay clean. The [scorer](quality_cases.exs)
reads the labels and SARIF independently. It checks multiplicity, the request
origin, destination and argument. It rejects incomplete scans. The
[engine test](../test/e2e/refinement_test.exs) also checks exact confidence,
evidence basis, paths, individual selection, snapshot replay and skip hashes.

| Observation | Frozen | Initial draft `next` | Current `legacy` | Current `next` |
| --- | ---: | ---: | ---: | ---: |
| Request sites graded high with a trace | 2/7 | 3/7 | 2/7 | 7/7 |
| Other review sites graded high | 8/8 | 1/8 | 8/8 | 0/8 |
| Path claimed after a known missing key raises | 1/1 | 1/1 | 1/1 | 0/1 |
| Findings on clean controls | 0/4 | 0/4 | 0/4 | 0/4 |
| Total findings | 15 | 15 | 15 | 15 |

A trace and a high grade are separate observations. The frozen scan graded
five of seven request sites high and traced three. Only two met both tests.
All four runs agreed on the 15 locations and SARIF primary fingerprints.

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

After implementing the refinement, we generated [1,152 more cases](field_matrix.exs)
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
pairs captured from `65303a5` on OTP 29. The history-based comparison also
runs the earlier scanner and checks both historical fingerprints by file.
These are variations of six examples. They measure consistency under small
edits and cannot establish accuracy across projects.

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
elixir -pa _build/prod/lib/jason/ebin bench/review.exs "$baseline" "$report"
rm "$report"
```

[The queue example](review.exs) reads just the two JSON documents with
Jason. It shows both evidence types and confidence levels, puts newly
traced paths first and excludes source text and review notes. It refuses
partial scans, filtered reports, unexamined reviews or missing changed
rows. It expects the actual baseline used for that scan.
It cannot authenticate a review file or evaluate the underlying code.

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
projects. The [public replay](README.md#replay-public-source-layouts) tests
source handling with inert probes. It has no labels for detection accuracy.

To measure accuracy, use independently labeled, authorized projects held
out from development. Have reviewers classify gained and lost findings,
confidence changes and reopened reviews. Record useful explanations, time
to triage and unresolved cases by rule. Evaluate build time, elapsed scan
time and memory separately.
