# Review a pull request locally

A caller can change the evidence for a finding outside the diff. Compare the
whole base and head with one trusted Sobelow build, one rule selection and
the same reviewed baseline. The [consumer](../tools/review/review.exs) uses Jason and the
comparison helper in this checkout. It reads three exported documents,
writes Markdown to stdout and makes no network requests.

```sh
elixir -pa _build/prod/lib/jason/ebin tools/review/review.exs --markdown \
  trusted.json base.json head.json
```

**Run the scanner and consumer from a trusted Sobelow checkout.** Use an
absolute baseline path outside the head checkout. Never run Mix in an
untrusted target or take the scanner, config, baseline or reports from the
pull request. If no findings have been accepted, use a file containing
`{"version":2,"entries":[]}` for all three commands. Keep raw reports private.
They can include review notes and expressions in trace messages.

## Try the caller change

This Bash example creates a disposable baseline for the synthetic quality
fixture. For a real review, supply your existing trusted file and the two
source trees to the scan commands instead. Use your CI job's `--exit` and
`--strict` settings on both scans.

```bash
set -eu
mix deps.get --only prod
MIX_ENV=prod mix escript.build
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R test/fixtures/apps/quality "$work/base"
cp -R "$work/base" "$work/head"
sed 's/from_constant("guide.txt")/from_constant(params["path"])/' \
  "$work/base/lib/page_controller.ex" > "$work/head/lib/page_controller.ex"

baseline="$work/trusted.json"
./sobelow --private --no-config --no-router --root "$work/base" \
  --write-baseline "$baseline" --baseline-owner demo \
  --baseline-reason "Synthetic fixture only" >/dev/null

for side in base head; do
  status=0
  ./sobelow --private --no-config --no-router --root "$work/$side" \
    --format json-v2 --baseline "$baseline" --strict --exit high \
    > "$work/$side.json" 2> "$work/$side.log" || status=$?
  # Findings (1) and incomplete scans (2) can both produce reports.
  if [ "$status" -gt 2 ]; then exit "$status"; fi
done

elixir -pa _build/prod/lib/jason/ebin tools/review/review.exs --markdown \
  "$baseline" "$work/base.json" "$work/head.json"
```

The example exits **1**. Only line 13 changed. The base accepted 15 reviews
and exited 0. The head accepts 14 and reopens this one. The location below
uses Elixir 1.20. Elixir 1.12 places the call at column 38.

- `SBLW019` at `lib/page_controller.ex:45:39` · argument 0 · `v2:c0b9af717cad` · accepted → reopened
  - low (`literal_argument`) → high (`request_path`) · path added
  - Head path · `lib/page_controller.ex:7:7` → `lib/page_controller.ex:13:5` → `lib/page_controller.ex:45:22` → `lib/page_controller.ex:45:39`

## Reading the result

The comparison joins visible findings **and** accepted suppressions by full
semantic ID. The summary shows a short ID and zero-based argument where
available. It uses `baseline.aliases` to associate earlier inline event reviews
with current IDs. Line or column shifts alone leave IDs and path digests
unchanged. Moving a file or changing the number of identical calls can create
new IDs. A base-only ID means the scan no longer observed it.

The two tables separate the scan's CI decision from its review history.
Accepted reviews correspond to `matched`. Reopened reviews correspond to
`changed` and can already be open on the base. Expired reviews are inactive.
Stale entries had no corresponding finding. Unexamined reviews block the
comparison. An existing finding without a baseline entry is unreviewed.

For each revision the consumer takes visible evidence from the report and
accepted evidence from the trusted review. A change in confidence, basis or
the digest of path files and messages goes in **Changed evidence**, even if
the grade stayed the same. Only file positions are shown for available
paths. Accepted rows have no exported trace. A state transition such as
expiry without a change in evidence goes in **Changed reviews**.

## CI and annotations

The script only renders a local summary. For a future integration, use one
summary per comparison and reserve inline annotations for a new, unsuppressed
finding with a known location on an added line. The reports alone cannot
identify added lines.

| Example | Where a reviewer should see it |
| --- | --- |
| New checked call on a changed line | One inline annotation at the new call and an entry in the summary |
| New path to an unchanged helper, lost path or changed confidence | Both grades and the available path locations in the summary |
| Unchanged unreviewed finding or a line move | Counts only |
| Expiry, stale reviews or coverage problems | Review and coverage tables in the summary |

For a comparable pair the command returns **the head's `policy.exit_status`**.
An existing high-confidence finding can still fail CI with zero new findings.
A new low-confidence finding can pass `--exit high`. Keep the scanner job's
decision when publishing the summary separately.

An unavailable comparison prints coverage where possible and returns **2**.
This can happen even if a non-strict partial scan returned 0. Rerun both
scans at `--threshold low` without `--skip` or `--ignore-files`. Use identical
source, rule, project and CI selections. Built-in development and test config
exclusions and files outside the selected rules still appear in the counts.

Regenerate older reports with this build. JSON v2 now records `inputs` with
the SHA-256 of the exact baseline bytes and source selection details, plus
`evidence.path_digest` on visible findings. A checksum catches accidentally
using two reviews with the same IDs but different evidence. It cannot
authenticate files or prove which commit was scanned. The original
[two-file queue](EVOLUTION.md#use-the-result-outside-the-scanner) remains
available for comparing a single report with a review file.
