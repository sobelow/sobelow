#!/usr/bin/env bash
# Run from a trusted scanner checkout after mix deps.get. All builds and
# the historical patch stay in a temporary directory. No target Mix tasks.
set -euo pipefail
cd "$(dirname "$0")/../.."
repo=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base=e1b5b89aeec1450c29b5530e3cbe9938dec4d395
# Tree of the rebased draft (72dc5d1). Rebase merging can give the
# commit a new ID without changing the compiler inputs.
draft=e2ebec52b61781c303904858213107afc3326daa
export MIX_ENV=prod MIX_DEPS_PATH="$repo/deps"
unset MIX_BUILD_PATH MIX_BUILD_ROOT

mkdir "$work/base" "$work/draft" "$work/current"
git archive "$base" | tar -x -C "$work/base"
git archive "$draft" | tar -x -C "$work/draft"
cp -R lib mix.exs mix.lock "$work/current/"
for dir in base draft current; do
  (cd "$work/$dir" && mix escript.build) >&2
done

# Qualify the unmodified frozen build before adding historical probes.
jason="$work/current/_build/prod/lib/jason/ebin"
elixir -pa "$jason" test/integration/cutover.exs "$work/current/sobelow" "$work/base/sobelow" >&2

flags=(--private --no-config --no-router --root "$repo/test/fixtures/apps/quality" --format sarif)
"$work/base/sobelow" "${flags[@]}" > "$work/base.sarif"
"$work/draft/sobelow" --engine next "${flags[@]}" > "$work/draft.sarif"
"$work/current/sobelow" --engine legacy "${flags[@]}" > "$work/legacy.sarif"
"$work/current/sobelow" --engine next "${flags[@]}" > "$work/next.sarif"

# Only after collecting the independent report, add the historical probe
# first without and then with its dedicated argument index.
(
  cd "$work/base"
  git init --quiet
  index=lib/sobelow/parse/flow/eval.ex
  git apply --exclude="$index" "$repo/tools/compatibility/base-probe.patch"
  mix escript.build
  cp sobelow "$work/registered"
  git apply --include="$index" "$repo/tools/compatibility/base-probe.patch"
  mix escript.build
) >&2
elixir -pa "$jason" test/integration/extensions.exs --compare "$work/registered" "$work/base/sobelow" >&2
elixir -pa "$jason" test/integration/field_matrix.exs "$work/current/sobelow" "$work/draft/sobelow" >&2
elixir -pa "$jason" tools/compatibility/quality.exs --verify \
  "$work/base.sarif" "$work/draft.sarif" "$work/legacy.sarif" "$work/next.sarif"
