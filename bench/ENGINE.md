# The isolated analysis engine

The Mix task and escript turn CLI arguments and allowed `.sobelow-conf`
settings into a request. Library callers supply the same input directly.
The scanner has no runtime switch, update service or shared collectors.
`--engine next` remains a CLI spelling and `"next"` remains the `json-v2`
identifier. The [qualification guide](README.md) describes how to compare
independent builds, add a rule and verify caller-owned snapshot reuse.

## From a request to a report

1. `Request.prepare!/1` validates the root and options. It computes the
   shared rule selection once per request.
   `Registry` supplies ordered categories, aliases, input kind and fixed
   argument positions. Rules with multiple signatures supply the position
   on the finding. A retired alias can still be looked up for old callers
   without becoming selectable.
2. `Workspace.projects/1` plans one project, or the shared root and ordered
   conventional child applications. No project module is compiled or called.
   Each project has its own short-lived ETS table. Workers attach its options
   and restore the previous context on return. Concurrent requests have independent
   settings, findings, diagnostics and cache lifetimes.
3. `Program.prepare/3` discovers files and prepares module, lexical, script,
   template, config and dependency inputs. The source parser returns original
   nodes with locations. It associates real comment directives with statements
   and records selected literal coordinates during parsing. The Elixir 1.12
   fallback accepts whole-line directives adjacent to declarations.
   A quoted `use` or `import` inside a helper does not set a role for the
   surrounding module. The parser retains the original quoted expression.
4. `FunctionAnalysis` shares call and pipe indexes for the current definition.
   `Program.Call` retains the original location while computing effective
   arguments for pipes and captures. The checked argument uses zero-based
   indexing. `findings/N` returns a list of findings to the caller.
   Workers return shared function source once per group of results.
   A function check can also register a `:project` phase. After the workers
   finish, `project_findings/1` receives the selected files once per project.
   The optional phase shares the same selection, error reporting and rule ID.
5. `Parse.Flow` links supported entry points, definitions and templates.
   `Evidence` grades the checked argument once. A controller request path
   can raise a helper finding to high confidence. A private argument seen only
   with literal values can receive low confidence. Ambiguous resolution,
   unsupported branches and unavailable paths retain a conservative result.
   A check's `confidence_policy/1` defaults to `:infer`. Checks can cap
   confidence with `:ceiling` or keep a rule-specific grade with `:rule`.
   Both preserve the path. The check owns the context that merits this
   choice, such as response headers or decoder options.
6. `Report` partitions suppressions, sorts occurrences and evaluates policy.
   `Report.render/3` can be called repeatedly. `CLI` writes output. The outer
   Mix task or escript handles process exit. The library returns `{:error, %Sobelow.ScanError{}}` for an invalid
   request or an unreadable requested baseline. A completed scan returns
   `{:ok, report}` even when the decision is nonzero.

## What the decision means

| Condition, in priority order | `report.exit_status` |
| --- | --- |
| Empty or failed scan | 2 |
| Partial scan with `strict: true` | 2 |
| Any unsuppressed finding reaches the requested exit level | 1 |
| Otherwise | 0 |

A non-strict partial result can exit 0. Always inspect `status`, `counts`
and `diagnostics`. `report.findings` includes all unsuppressed occurrences.
`Report.visible/1` selects the display subset. `checks_run` counts individual
invocations. A rule can run many times.

`json-v2` includes `projects`, `coverage`, active rule IDs, diagnostics,
policy totals, displayed findings, suppression reasons and review state.
Findings include a project-relative location, historical fingerprints, a
semantic ID and evidence. A template assignment is a link to a render site.
It does not establish that a particular request reached it. Verbose text
and SARIF include available paths. Raw reports, review notes and snapshots
can be sensitive even if a renderer omits source snippets.

## Review identity and isolation

- Old skips still use the existing phash2 and MD5 inputs. Preserve original
  AST and line metadata until those hashes have been computed. Historical
  TLS filenames can depend on how a root was supplied.
- The `v2:` SHA-256 input includes rule ID, relative file, enclosing signature
  when available, call descriptor, argument, relevant AST without locations,
  variable and rule attributes. Call and enclosing signatures serialize
  a fixed list of fields in the order used by the draft reference file.
  New presentation fields on these descriptors cannot partition duplicates.
  The key includes occurrence count and ordinal
  among identical keys. A new copy invalidates old reviews of that group.
  A rename, an edited expression or a different project scope can require
  review. Two indistinguishable copies can exchange places.
- A separate review context records confidence, evidence basis and a digest
  of trace files and step messages without line or column numbers. Changed
  or missing context puts the ID in `baseline.changed` and leaves the finding
  visible unless another suppression applies. This protects against a newly
  observed request path to a previously reviewed helper. Unmodeled paths
  and additional callers can still require manual review.
- `--skip` enables historical and inline skips. A v2 baseline is a separate,
  explicit input. A review requires matching ID, rule, file and evidence.
  File generation requires a complete scan and a new path. Read the proposed
  entries and remove unapproved ones before using the file. Review expiry
  is evaluated each run. See [usage rules](../usage-rules.md).
- In workspace mode the shared root handles configuration and dependency
  inputs. Child projects use their own source, template, dependency and
  historical skip files. Endpoint origin lookup also considers shared
  configuration for the child's application. Workspace v2 IDs include
  `apps/<child>/`. Cross-child flow resolution and evaluation of dynamic
  Mix configuration are outside this model.

## Repeated scans

```elixir
opts = [root: "test/fixtures/apps/basic", router: :none]
{:ok, first} = Sobelow.scan([snapshot: true] ++ opts)
{:ok, second} = Sobelow.scan([snapshot: first.snapshot] ++ opts)
true = Sobelow.Report.render(first, "json-v2") == Sobelow.Report.render(second, "json-v2")
Map.take(second.stats, [:source_reads, :ast_parses, :snapshot_hits, :snapshot_misses])
```

A snapshot belongs to a trusted caller. Keep it in memory. The schema,
Elixir and OTP versions, project root, skip mode, artifact kind, path and
SHA-256 of the bytes govern reuse. A scan rediscovers paths and reads
contents even if size and mtime match. Successful syntax, template, lexical,
file metadata and literal lockfile artifacts can be reused. Failures are
retried. The returned snapshot drops unused inputs. Nothing is written to
a shared or on-disk cache.

Every scan recomputes cross-file links, selections, rule results, historical
skips, baseline decisions and exits. This trades potential speed for
simpler invalidation. It can cost more to hash and retain data than to
parse a small project. A snapshot holds source-derived terms for as long
as the caller keeps it.

## Analysis limits

- The flow pass starts at public two-argument controller functions and
  LiveView `handle_event/3` and `handle_params/3` callbacks. It follows a
  subset of calls, branches and data structures. It records the first
  supported path for an argument. When both URL and ordinary request paths
  reach it, Sobelow retains one of each. The URL path explains the field
  selection without raising confidence on its own.
  Dynamic dispatch, macros, multiple clauses and guards can prevent proof.
  Inspect the confidence and location of each change.
- The ETF handoff pass makes its own bounded decisions using the shared
  project scope and default argument resolver. It tracks up to five levels
  of calls, 12 clauses per target, 256 evaluations and 256 branch choices
  per entry point. A path connects the entry point to the original decoder.
  It omits intermediate steps. An annotation on one caller cannot suppress
  a second caller. The review records a digest of the observed paths and
  ignores line numbers in the display variable.
- The flow limits are 256 helper calls, depth 12, 8 value alternatives,
  128 fields, field depth 12 and 48 trail steps. Independent scalar choices
  in a new field can share one container. Distinct branch containers keep
  their own tags and payloads. When the alternative limit is reached, an
  unknown value prevents the remaining literals from proving a fixed input.
  Capture expansion is bounded at 255 arguments. A reported limit makes
  coverage incomplete. These are analysis budgets. The scanner places no
  overall limit on process memory, file size or runtime.
- The six existing `Vuln` checks read literal package versions. They provide
  no general advisory feed. Missing dependency metadata cannot establish
  that dependencies are up to date. Keep the existing dependency audit.
- Parsing creates BEAM terms, including atoms. For untrusted input, prefer
  a disposable, resource-limited process with read-only sources. Use a
  trusted scanner checkout or escript. Avoid loading a target with Mix.

When qualifying another project, run both builds on the same authorized,
immutable inputs with identical selections. Review every lost high-confidence
finding, new finding, confidence transition, changed hash and CI decision.
Include projects with skips, malformed inputs, templates, umbrella layouts
and large source files. Compare elapsed time and memory separately.
Track confirmed true and false positives, unknowns, coverage failures
and review effort by rule. Synthetic matches alone cannot establish
real-world detection quality.
