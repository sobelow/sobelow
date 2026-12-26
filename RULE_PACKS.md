# Custom rule packs

Sobelow's experimental extension API lets a team check its own Elixir APIs
without editing the scanner. Rule packs are ordinary Elixir dependencies of a
trusted caller. Compile them with that caller and pass the pack modules to
`Sobelow.scan/1`.

```elixir
{:ok, report} =
  Sobelow.scan(
    root: "/path/to/target",
    rule_packs: [ExamplePack],
    only: ["ExamplePack", "Traversal"],
    strict: true,
    exit: :high
  )

IO.puts(Sobelow.Report.render(report, "json-v2"))
System.halt(report.exit_status)
```

The caller controls its BEAM code path and the pack list. Sobelow parses files
under the scan root as data. It never searches that root for rule modules,
adds it to the code path, or reads a pack list from target configuration.
Pack callbacks run with the caller's VM privileges. Only pass code you would
trust as a dependency of your scanner. The stock Mix task and escript use
bundled rules. Build an operator-owned wrapper when distributing a scanner
with a fixed set of custom rules.

## Authoring a pack

Implement the `Sobelow.RulePack` behaviour's `manifest/0` callback to declare
a namespace, a Sobelow version requirement and the rule modules. Each rule
implements `definition/0` and `check/1` from `Sobelow.Rule`. See the
[example Mix package](https://github.com/sobelow/sobelow/tree/main/examples/rule_pack)
for complete function, template and router pipeline rules.

| Contract | What to supply |
| --- | --- |
| Namespace | Pick an organization- or package-specific namespace beginning with an uppercase ASCII letter and containing only ASCII letters and digits. Use it to select or ignore the whole pack. Built-in categories reserve their names. |
| Rule name | Use `Namespace.Check` with the same character rules for `Check`. Use this name for selection and inline skips. |
| Rule ID | Use `Namespace/stable-slug` with lowercase ASCII letters, digits and optional separating hyphens in the slug. Keep it stable across releases for SARIF and v2 reviews. Bundled rules use the `SBLW` ID space. |
| Compatibility | Use an Elixir version requirement such as `"~> 0.20.0"`. Declare the compatible range in your Mix dependency too. Adopt a new rule ID if its meaning changes enough to invalidate old reviews. |

Registration rejects incompatible manifests, reserved names and duplicate
namespaces, modules, names or IDs in the same request. Namespaces are local
to a request. Choose one you control so independently distributed packs can
be used together. The caller should pin its pack versions alongside Sobelow
for reproducible CI scans.

A rule receives a `Sobelow.Rule.Input` for every declared input kind.

- `:function` supplies a definition and its controller flag. With scripts
  enabled, top-level expressions are exposed as a synthetic function.
- `:template` supplies parsed expressions from one discoverable EEx or HEEx
  file. A rule can declare both `:function` and `:template` inputs.
- `:pipeline` supplies a single Phoenix pipeline in a discovered or explicitly
  selected router. Sobelow handles pipeline skips using the declared name or
  namespace.

Return a list of `Sobelow.Rule.Match` values using original nodes from the
input AST. `Sobelow.Rule.dynamic_calls/4` matches variable arguments using
Sobelow's lexical and pipe handling. The argument index is zero-based after
pipe insertion. Supply an argument index to associate a function match
with evidence for that argument. A match may set `:infer` (default),
`:ceiling` or `:rule` as its confidence policy. The latter two retain
available request paths while preventing promotion through those paths.
Ambiguous ownership can lower confidence.

Keep callbacks independent of process state. Sobelow can run checks for
different files concurrently. Keep display labels and descriptions free
of source text and other sensitive values.

The scanner cannot infer the external state a pack might consult. When
`rule_packs` is nonempty, an incremental request can reuse successful
file-local preparation only. It rebuilds links and runs all selected
checks again. A failed callback prevents publication of an incremental
cache. A finite `timeout_ms` also covers pack registration. Cancellation
cannot undo side effects performed by a callback.

## Scan behavior

Explicitly supplied packs participate in the ordinary `only` and `ignore`
options. A pack is selected by default when it is passed with an empty
`only` list. Ignore takes precedence. Inline function and pipeline skips
use the rule name or pack namespace. The historical skip file and v2 reviews
use the generated fingerprints and semantic IDs. Keep the rule name and
description stable if you rely on historical skip hashes.

A rule exception, throw, exit, or invalid return produces a redacted
`analysis_error` with its rule ID and file. Other checks and inputs continue.
A scan with successful checks has partial coverage, which exits 2 when
strict. A scan with rule failures and no successful checks is failed and
exits 2. When an examined router has no pipelines, each selected pipeline
rule counts as one successful check without a call to `check/1`. A missing
router leaves pipeline-only rules out of the plan.

Registration errors return `{:error, %Sobelow.ScanError{}}` before analysis.
The API shares the existing verbose, machine and review outputs.

## Experiment and compatibility

The separate [example package](https://github.com/sobelow/sobelow/tree/main/examples/rule_pack)
can be built from the source checkout.

```sh
cd examples/rule_pack
MIX_ENV=prod mix deps.get
MIX_ENV=prod mix escript.build
./example_pack /path/to/target
```

The extension smoke test compares that wrapper against the original build
that adds the same probes to the internal registry. The two runs agree on
finding locations, confidence, call descriptors, function argument evidence,
coverage and CI decisions. The packaged rules own their names and IDs.

The proposed compatibility surface is the two behaviours, the input and match
structs, and the documented helper. Bundled-rule internals such as
the finding struct, the lexical index and the dispatch registry can evolve
independently. This is an experimental API. Track Sobelow's release notes and
declare a narrow compatibility range until the contract stabilizes.

Additional input kinds such as full router files, configuration, dependencies
and project-wide passes would need public input types and coverage rules.
The current trust model assumes cooperative code. Running untrusted or
nonterminating callbacks would require process isolation outside the
scanner VM. The stock CLI does not have a pack configuration interface.
