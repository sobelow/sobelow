#!/usr/bin/env bash
# Run from a trusted checkout with dependencies already fetched. Only Sobelow
# builds under Mix. All inputs are local synthetic fixtures.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
reference=60bde2b19a1b1acada889f847421e32ac45c52b5
export MIX_ENV=prod MIX_DEPS_PATH="$repo/deps"
unset MIX_BUILD_PATH MIX_BUILD_ROOT

mkdir "$work/reference" "$work/current"
git archive "$reference" lib mix.exs mix.lock | tar -x -C "$work/reference"
cp -R lib mix.exs mix.lock "$work/current/"
for dir in reference current; do
  (cd "$work/$dir" && mix escript.build) >&2
done

candidate="$work/current/sobelow"
before="$work/reference/sobelow"
jason="$work/current/_build/prod/lib/jason/ebin"
elixir -pa "$jason" bench/cutover.exs "$candidate" "$before" >&2
elixir -pa "$jason" bench/field_matrix.exs "$candidate" "$before" >&2
elixir -pa "$work/current/_build/prod/lib/*/ebin" bench/compare.exs \
  --reference "$before" --candidate "$candidate" --fail-on-change --strict --no-router \
  test/fixtures/apps/basic test/fixtures/apps/quality > "$work/comparison.json" || {
    cat "$work/comparison.json" >&2
    exit 1
  }

for dir in reference current; do
  "$work/$dir/sobelow" --no-config --no-router --strict --root "$repo/test/fixtures/apps/quality" \
    --format sarif > "$work/$dir.sarif"
done
elixir -pa "$jason" bench/quality.exs --verify "$work/reference.sarif" "$work/current.sarif"
