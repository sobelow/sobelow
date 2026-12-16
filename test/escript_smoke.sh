#!/usr/bin/env bash
set -euo pipefail

scan_tmp=$(mktemp -d)
trap 'rm -rf "$scan_tmp"' EXIT

python3 -B -m test.integration.agent.smoke
python3 -B -m test.integration.agent.assistant_smoke
elixir -pa _build/prod/lib/jason/ebin -pa _build/prod/lib/sobelow/ebin \
  tools/compatibility/qualify.exs --root test/fixtures/apps/quality > "$scan_tmp/qualification.jsonl"
grep -q '"decision":"pass"' "$scan_tmp/qualification.jsonl"
MIX_ENV=prod mix hex.build --output "$scan_tmp/package.tar" > "$scan_tmp/hex.log"
tar -xOf "$scan_tmp/package.tar" contents.tar.gz > "$scan_tmp/contents.tar.gz"
tar -tzf "$scan_tmp/contents.tar.gz" > "$scan_tmp/contents.txt"
if grep -Eq '^(\./)?(bench|examples|guides|test|tools)/|\.py$' "$scan_tmp/contents.txt"; then
  echo "Unexpected contributor files in Hex package" >&2
  exit 1
fi
for asset in usage-rules.md usage-rules/skills/sobelow/SKILL.md AGENT_INTEGRATION.md; do
  tar -xOzf "$scan_tmp/contents.tar.gz" "$asset" | cmp - "$asset"
done

expect_status() {
  local expected=$1
  shift
  local actual=0
  ./sobelow "$@" > "$scan_tmp/stdout" 2> "$scan_tmp/stderr" || actual=$?
  if [ "$actual" -ne "$expected" ]; then
    cat "$scan_tmp/stderr" >&2
    printf 'Expected exit %s, got %s\n' "$expected" "$actual" >&2
    exit 1
  fi
}

expect_status 0 --no-config --details SBLW019
cp "$scan_tmp/stdout" "$scan_tmp/details"
expect_status 0 --no-config --details Traversal.FileModule
cmp "$scan_tmp/details" "$scan_tmp/stdout"
expect_status 1 --no-config --details SBLW999999
grep -q 'valid module was not selected' "$scan_tmp/stderr"

for engine in next legacy; do
  expect_status 1 --private --no-config --engine "$engine" --format json-v2 --details PRIVATE
  test ! -s "$scan_tmp/stderr"
  python3 -c 'import json,sys; assert json.load(sys.stdin) == {"ok":False,"error":"unknown_rule","schema_version":1}' < "$scan_tmp/stdout"
  if mix sobelow --private --no-config --engine "$engine" --format json --details PRIVATE >"$scan_tmp/mix-details"; then
    echo "Mix accepted an unknown rule" >&2
    exit 1
  else
    test "$?" = 1
  fi
  cmp "$scan_tmp/stdout" "$scan_tmp/mix-details"
done

expect_status 0 --private --root test/fixtures/apps/basic --format sarif
elixir -pa _build/prod/lib/jason/ebin -e '
  report = System.argv() |> hd() |> File.read!() |> Jason.decode!()
  [run] = report["runs"]
  true = report["version"] == "2.1.0"
  true = run["results"] != []
  true = Enum.all?(run["results"], &is_binary(&1["ruleId"]))
' "$scan_tmp/stdout"

scan_workspace=$PWD
expect_status 0 --private --root test/fixtures/apps/basic --format github
grep -q '^::warning file=test/fixtures/apps/basic/lib/basic_web/controllers/page_controller.ex,' "$scan_tmp/stdout"

expect_status 0 --private --root "$scan_workspace/test/fixtures/apps/basic" --format github
grep -q '^::warning file=test/fixtures/apps/basic/lib/basic_web/controllers/page_controller.ex,' "$scan_tmp/stdout"

(
  cd test/fixtures/apps/basic
  GITHUB_WORKSPACE="$scan_workspace" "$scan_workspace/sobelow" --private --format github \
    > "$scan_tmp/stdout" 2> "$scan_tmp/stderr"
)
grep -q '^::warning file=test/fixtures/apps/basic/lib/basic_web/controllers/page_controller.ex,' "$scan_tmp/stdout"

expect_status 0 --private --root test/fixtures/apps/basic --format github --out "$scan_tmp/findings.log"
test ! -s "$scan_tmp/stdout"
grep -q '^::warning file=' "$scan_tmp/findings.log"

expect_status 1 --private --exit high --root test/fixtures/apps/basic --format github

expect_status 0 --private --with-code --root test/fixtures/apps/basic --format quiet

expect_status 1 --private --root "$scan_tmp/missing"
grep -q 'Scan root is not a directory' "$scan_tmp/stderr"
expect_status 1 --private --format jsson
grep -q 'Invalid --format' "$scan_tmp/stderr"
expect_status 1 --private --exit high --root test/fixtures/apps/basic --format json
expect_status 1 --private --exit medium --root test/fixtures/apps/basic --format json
expect_status 1 --private --exit low --root test/fixtures/apps/basic --format json
for threshold in high medium low; do
  expect_status 0 --private --exit "$threshold" --root test/fixtures/apps/basic --format quiet \
    --ignore Config,XSS,SQL,CI,RCE,DOS,Traversal,Misc,Vuln
done

cp -R test/fixtures/apps/basic "$scan_tmp/app"
printf 'defmodule Broken do\n def nope(\n' > "$scan_tmp/app/lib/broken.ex"
expect_status 0 --private --root "$scan_tmp/app" --format json --summary
grep -q 'unparseable: 1' "$scan_tmp/stderr"
expect_status 2 --private --root "$scan_tmp/app" --strict
grep -q 'broken.ex' "$scan_tmp/stderr"
printf 'retained\n' > "$scan_tmp/app/.sobelow-skips"
expect_status 2 --root "$scan_tmp/app" --format json-v2 --mark-skip-all
grep -q '"status": "partial"' "$scan_tmp/stdout"
grep -q '"exit_status": 2' "$scan_tmp/stdout"
grep -q 'complete scan is required' "$scan_tmp/stderr"
test "$(cat "$scan_tmp/app/.sobelow-skips")" = retained
rm "$scan_tmp/app/.sobelow-skips" "$scan_tmp/app/lib/broken.ex"

mkdir -p "$scan_tmp/app/lib/basic_web/templates/page"
printf '<%%= (1 %%>' > "$scan_tmp/app/lib/basic_web/templates/page/broken.html.eex"
expect_status 2 --private --root "$scan_tmp/app" --strict
grep -q 'broken.html.eex' "$scan_tmp/stderr"
rm "$scan_tmp/app/lib/basic_web/templates/page/broken.html.eex"

printf 'defmodule BrokenInline do\n def show(body), do: ~H"{raw(@body)"\nend\n' > "$scan_tmp/app/lib/broken_inline.ex"
expect_status 2 --private --root "$scan_tmp/app" --strict
grep -q 'broken_inline.ex' "$scan_tmp/stderr"
expect_status 2 --engine next --root "$scan_tmp/app" --strict --format json
grep -q 'broken_inline.ex' "$scan_tmp/stderr"
grep -q '"total_findings"' "$scan_tmp/stdout"
rm "$scan_tmp/app/lib/broken_inline.ex"

mkdir "$scan_tmp/baseline-only"
printf 'reviewed-fingerprint\n' > "$scan_tmp/baseline-only/.sobelow-skips"
expect_status 0 --private --root "$scan_tmp/baseline-only" --clear-skip
test ! -e "$scan_tmp/baseline-only/.sobelow-skips"
expect_status 0 --private --root "$scan_tmp/baseline-only" --clear-skip

printf '[invalid(\n' > "$scan_tmp/app/.sobelow-conf"
expect_status 1 --private --root "$scan_tmp/app"
grep -q 'configuration file' "$scan_tmp/stderr"
# Exercise the default and explicit fallback in separate VMs.
expect_status 0 --root test/fixtures/apps/basic --format json-v2
cp "$scan_tmp/stdout" "$scan_tmp/default.json"
expect_status 0 --engine next --root test/fixtures/apps/basic --format json-v2
MIX_ENV=prod mix sobelow --root test/fixtures/apps/basic --format json-v2 > "$scan_tmp/mix.json"
# Atom ordering can differ between Mix and escript VMs. Compare every value
# and array position, allowing a different ordering of object properties.
elixir -pa _build/prod/lib/jason/ebin -e '
  [report] = System.argv() |> Enum.map(&(File.read!(&1) |> Jason.decode!())) |> Enum.uniq()
  %{"engine" => "next", "status" => "complete"} = report
' "$scan_tmp/default.json" "$scan_tmp/stdout" "$scan_tmp/mix.json"
expect_status 0 --root test/fixtures/apps/basic --format json-v2 --diff "$scan_tmp/mix.json"
test ! -s "$scan_tmp/stdout"
expect_status 0 --engine legacy --private --root test/fixtures/apps/basic --format json
grep -q '"total_findings": 10' "$scan_tmp/stdout"
expect_status 0 --engine next --root test/fixtures/apps/basic --format json
grep -q '"total_findings": 10' "$scan_tmp/stdout"
expect_status 1 --engine next --root test/fixtures/apps/basic --exit high --format sarif
grep -q '"codeFlows"' "$scan_tmp/stdout"
expect_status 1 --engine next --root test/fixtures/apps/basic --only XSS.Raw --exit --format quiet
expect_status 1 --engine next --root test/fixtures/apps/basic --only Misc.FilePath
expect_status 2 --engine next --root test/fixtures/apps/no_router --only Config.CSRF --no-router
grep -q 'empty' "$scan_tmp/stderr"

cp -R test/fixtures/apps/no_router "$scan_tmp/threshold"
printf 'defmodule Paths do\n def read(p), do: File.read(p)\nend\n' > "$scan_tmp/threshold/lib/path.ex"
expect_status 1 --root "$scan_tmp/threshold" --no-router --threshold high --exit low --format json
grep -q '"total_findings": 0' "$scan_tmp/stdout"

for engine in legacy next; do
  expected=0
  if [ "$engine" = next ]; then expected=1; fi
  expect_status "$expected" --private --engine "$engine" --root "$scan_tmp/threshold" \
    --no-router --threshold high --exit low --format json
  grep -q '"total_findings": 0' "$scan_tmp/stdout"
done

# Project checks must run on the default command and its fallback.
cp -R test/fixtures/apps/no_router "$scan_tmp/project"
cat > "$scan_tmp/project/lib/reader.ex" <<'EX'
defmodule Reader do
  def decode(raw), do: Plug.Crypto.non_executable_binary_to_term(raw, [:safe])
end
EX
cat > "$scan_tmp/project/lib/caller.ex" <<'EX'
defmodule Caller do
  def read(conn), do: Reader.decode(conn.params["field"])
end
EX
project=(--private --no-config --no-router --root "$scan_tmp/project" --only Misc.BinToTerm --exit high)
expect_status 1 "${project[@]}" --format json
grep -q 'unchecked handoff' "$scan_tmp/stdout"
cp "$scan_tmp/stdout" "$scan_tmp/project.json"
expect_status 1 "${project[@]}" --engine legacy --format json
cmp "$scan_tmp/project.json" "$scan_tmp/stdout"

# Explicit ETF budgets apply to the isolated engine only. A hit is
# incomplete coverage even when the checked helper is in another file.
expect_status 2 "${project[@]}" --strict --format json-v2 --etf-depth 1
grep -q '"reason": "depth_limit"' "$scan_tmp/stdout"
grep -q '"limit": "etf_depth"' "$scan_tmp/stdout"
grep -q '"attempted": 2' "$scan_tmp/stdout"
expect_status 1 "${project[@]}" --strict --format json-v2 --etf-depth 2
grep -q '"status": "complete"' "$scan_tmp/stdout"
grep -q '"etf_depth": 2' "$scan_tmp/stdout"
expect_status 1 "${project[@]}" --etf-depth 0
grep -q 'Invalid scan option etf_depth' "$scan_tmp/stderr"
expect_status 1 "${project[@]}" --engine legacy --etf-depth 2
grep -q 'Use --engine next' "$scan_tmp/stderr"

cat >> "$scan_tmp/project/lib/caller.ex" <<'EX'
defmodule Another do
  def action(conn), do: continue(conn.params["cursor"])
  defp continue(input), do: continue(input)
end
EX
expect_status 1 "${project[@]}" --strict --format json-v2
grep -q '"status": "complete"' "$scan_tmp/stdout"

cat >> "$scan_tmp/project/lib/caller.ex" <<'EX'
defmodule Recursive do
  def action(conn), do: step(conn.params["cursor"])
  defp step(input) when is_binary(input), do: Reader.decode(input)
  defp step(input), do: step(input)
end
EX
expect_status 2 "${project[@]}" --strict --format json-v2
grep -q '"status": "partial"' "$scan_tmp/stdout"
grep -q '"status": "analysis_limit"' "$scan_tmp/stdout"
grep -q '"reason": "recursive_call"' "$scan_tmp/stdout"
grep -q '"rule_id": "SBLW014"' "$scan_tmp/stdout"

# Only explicit v2 baseline creation may write the review file.
mkdir -p "$scan_tmp/workspace/apps"
cp -R test/fixtures/apps/basic "$scan_tmp/workspace/apps/one"
cp -R test/fixtures/apps/basic "$scan_tmp/workspace/apps/two"
expect_status 1 --private --engine legacy --workspace --root "$scan_tmp/workspace"
grep -q 'Use --engine next' "$scan_tmp/stderr"
workspace=(--no-config --workspace --root "$scan_tmp/workspace" --format json-v2)
expect_status 0 "${workspace[@]}" --write-baseline reviewed.json --baseline-owner team --baseline-reason checked
grep -q '"unsuppressed": 20' "$scan_tmp/stdout"
grep -q '"schema_version": 2' "$scan_tmp/stdout"
cp "$scan_tmp/workspace/reviewed.json" "$scan_tmp/original"
expect_status 1 "${workspace[@]}" --write-baseline reviewed.json --baseline-owner other --baseline-reason unchecked
cmp "$scan_tmp/original" "$scan_tmp/workspace/reviewed.json"
expect_status 0 "${workspace[@]}" --baseline reviewed.json --exit low
grep -q '"suppressed": 20' "$scan_tmp/stdout"
grep -q '"unsuppressed": 0' "$scan_tmp/stdout"
cmp "$scan_tmp/original" "$scan_tmp/workspace/reviewed.json"

# The comparison driver runs real executables and must report missing
# reference output separately from a measured difference.
compare=(elixir -pa _build/prod/lib/jason/ebin -pa _build/prod/lib/sobelow/ebin tools/compatibility/compare.exs)
"${compare[@]}" --fail-on-change test/fixtures/apps/basic > "$scan_tmp/comparison"
grep -q '"changed": false' "$scan_tmp/comparison"
comparison_status=0
"${compare[@]}" --fail-on-change --threshold high --exit low "$scan_tmp/threshold" \
  > "$scan_tmp/comparison" 2> "$scan_tmp/diagnostics" || comparison_status=$?
test "$comparison_status" -eq 1
grep -q '"changed": true' "$scan_tmp/comparison"
printf 'def missing(' > "$scan_tmp/threshold/lib/broken.ex"
comparison_status=0
"${compare[@]}" "$scan_tmp/threshold" > "$scan_tmp/comparison" \
  2> "$scan_tmp/diagnostics" || comparison_status=$?
test "$comparison_status" -eq 2
grep -q '"reference_coverage"' "$scan_tmp/comparison"
grep -q '"status": "partial"' "$scan_tmp/comparison"
grep -q '"unparseable": 1' "$scan_tmp/comparison"
comparison_status=0
"${compare[@]}" --strict "$scan_tmp/threshold" > "$scan_tmp/comparison" \
  2> "$scan_tmp/diagnostics" || comparison_status=$?
test "$comparison_status" -eq 2
grep -q '"status": "unavailable"' "$scan_tmp/comparison"
grep -q '"candidate_status": "partial"' "$scan_tmp/comparison"

# Consume only exported documents with Jason on the code path. The four
# newly observed paths come first. A partial queue would mislead reviewers.
review_fixture="$PWD/test/fixtures/compatibility/65303a5_reviews.json"
cp -R test/fixtures/apps/quality "$scan_tmp/quality"
reviewed=(--engine next --no-config --no-router --private --root "$scan_tmp/quality" \
  --baseline "$review_fixture" --exit high --format json-v2)
queue=(elixir -pa _build/prod/lib/jason/ebin tools/review/review.exs "$review_fixture" "$scan_tmp/stdout")
expect_status 1 "${reviewed[@]}"
"${queue[@]}" > "$scan_tmp/queue"
elixir -pa _build/prod/lib/jason/ebin -e '
  bytes = System.argv() |> hd() |> File.read!()
  false = String.contains?(bytes, ["quality-fixture", "Synthetic review", "message"])
  %{"counts" => %{"matched" => 8, "changed" => 7}, "queue" => items,
    "changes" => %{"new_path" => 4, "lost_path" => 1, "changed_evidence" => 2}
  } = Jason.decode!(bytes)
  7 = length(items)
  for item <- Enum.take(items, 4) do
    "new_path" = item["change"]
    %{"basis" => "request_path", "confidence" => "high"} = item["to"]
  end
  2 = Enum.count(items, &(&1["to"]["basis"] == "literal_argument"))
  [%{"from" => %{"basis" => "request_path"}, "to" => %{"basis" => "unresolved"}}] =
    Enum.filter(items, &(&1["change"] == "lost_path"))
' "$scan_tmp/queue"

# The seven already reopened reviews belong to the base. Only the changed
# caller adds a new path in this comparison. Keep the head's exit decision.
cp "$scan_tmp/stdout" "$scan_tmp/base.json"
markdown=(elixir -pa _build/prod/lib/jason/ebin tools/review/review.exs --markdown \
  "$review_fixture" "$scan_tmp/base.json" "$scan_tmp/stdout")
expect_review() {
  local status=0
  "${markdown[@]}" > "$scan_tmp/review.md" || status=$?
  test "$status" -eq "$1"
  if grep -Eq 'quality-fixture|Synthetic review|PRIVATE_FIELD|params\[' "$scan_tmp/review.md"; then
    exit 1
  fi
}
controller="$scan_tmp/quality/lib/page_controller.ex"
sed 's/from_constant("guide.txt")/from_constant(params["PRIVATE_FIELD"])/' "$controller" > "$scan_tmp/head.ex"
mv "$scan_tmp/head.ex" "$controller"
expect_status 1 "${reviewed[@]}"
expect_review 1
grep -q "0 new findings .* 1 evidence change" "$scan_tmp/review.md"
grep -q "Head path .*lib/page_controller.ex:13:.*lib/page_controller.ex:45:" "$scan_tmp/review.md"
cp "$scan_tmp/review.md" "$scan_tmp/first.md"
expect_review 1
cmp "$scan_tmp/first.md" "$scan_tmp/review.md"

expect_incomplete_queue() {
  local status=0
  "${queue[@]}" > "$scan_tmp/queue" 2> "$scan_tmp/review-error" || status=$?
  test "$status" -eq 2
  test ! -s "$scan_tmp/queue"
  grep -q 'complete, unfiltered' "$scan_tmp/review-error"
}
expect_status 1 "${reviewed[@]}" --threshold high
expect_incomplete_queue
expect_review 2
grep -q 'Comparison unavailable' "$scan_tmp/review.md"
expect_status 1 "${reviewed[@]}" --only SQL.Query
expect_incomplete_queue
printf 'def invalid(' > "$scan_tmp/quality/lib/broken.ex"
expect_status 2 "${reviewed[@]}" --strict
expect_incomplete_queue
expect_review 2
grep -q 'unparseable at .*lib/broken.ex' "$scan_tmp/review.md"

elixir -pa _build/prod/lib/jason/ebin test/integration/cutover.exs ./sobelow

# Build a disposable scanner with three extra checks. Keep its registrations
# out of the shipped build and run both engines against the same project.
elixir -pa _build/prod/lib/jason/ebin test/integration/extensions.exs
elixir -pa _build/prod/lib/jason/ebin test/integration/field_matrix.exs ./sobelow
elixir -pa _build/prod/lib/jason/ebin test/integration/field_matrix.exs --filters ./sobelow

# Compare both project shapes with fresh scans on every supported runtime.
elixir -pa _build/prod/lib/jason/ebin -pa _build/prod/lib/sobelow/ebin \
  test/integration/incremental_edits.exs 98 64

python3 -B -m test.integration.editor
python3 -B -m test.integration.editor --incremental

printf 'Escript smoke checks passed\n'
