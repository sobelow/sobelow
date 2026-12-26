# Checking a path argument independently of the report

Read `labels.json` alongside the example source. Each label explains why the
selected input reaches the first argument of `File.read/1` or stops earlier.
The helper always reads a variable path. Its finding stays present even
when application configuration supplies the path.

Run `mix test test/e2e/trace_corpus_test.exs` at the Sobelow root. The test
installs one overlay at a time under `lib/` and restores it on exit. It checks
the finding, both historical skip formats, the selected source and sink,
and the ordered steps in SARIF and verbose text. Edit labels by inspecting
the code. Generating them from a scan would hide the mistakes they test for.

## Checking the callback separately

The base project contains the server-selected variant. The two URL variants
replace only `lib/file_live.ex`. All three use the same route and reader.
Compile an isolated copy with Elixir 1.16 or later to satisfy the locked
`phoenix_template` dependency.
Sobelow itself reads the source on its full supported matrix without building
the fixture or depending on Phoenix.

```sh
fixture="$PWD/test/fixtures/apps/trace_corpus"
work=$(mktemp -d)
cp -R "$fixture/." "$work/"
cd "$work"
mix deps.get
mix compile --warnings-as-errors
mix run --no-start verify.exs live_server
for variant in live_url live_pattern; do
  cp "variants/$variant.ex" lib/file_live.ex
  mix compile --warnings-as-errors
  mix run --no-start verify.exs "$variant"
done
```

The probe asks Phoenix to resolve `/files/mix.lock`, invokes the matched
callback, and checks the arguments reaching the reader and file API.
The configured path is `mix.exs`. Both paths are local fixture files. The
probe starts no endpoint. Keep this intentionally unsafe example offline.

For an independent reachability analysis, point the other tool at the
compiled copy after each `mix compile`. Callback reachability is expected
in all three LiveViews. URL-to-path evidence is expected only in the latter
two. The ordinary module control has no LiveView behaviour. See the
[callback contract](https://hexdocs.pm/phoenix_live_view/Phoenix.LiveView.html#c:handle_params/3).
