# The isolated analysis engine

The CLI and escript select `next` by default. `--engine legacy` runs
the fallback. See the [cutover evidence and migration guide](CUTOVER.md).
[Run the comparison](../tools/compatibility/README.md) from a trusted scanner checkout. The [extension and quality comparison](EVOLUTION.md)
tests whether a rule, an analysis improvement and a reporting integration
can be developed independently.

## What is independent

| Path | Purpose | Shares work with `next` |
| --- | --- | --- |
| Frozen `e1b5b89` escript | Reference for original user-visible behavior | Nothing from this branch |
| `--engine legacy` | Verify existing callers and isolate shared fixes | Registry, rules, many parser helpers and renderer code |
| `--engine next` | Evaluate the new execution and policy model | Same engine as `Sobelow.scan/1` |
| `Sobelow.scan(snapshot: previous)` | Check that reusing inputs preserves fresh results | All analysis and reporting after file preparation |
| `Sobelow.scan(incremental: previous)` | Reuse evidence and function results after edits | Discovery, definition index, dependency validation, project passes and policy |

Use the frozen build when asking whether a change in a shared helper
altered behavior. Both branch paths can make the same mistake. The seven
legacy output formats and the two historical skip hashes remain separate
contracts. The new structured format is explicitly versioned.

## From a request to a report

1. `Engine.scan/2` calls `Request.validate!/1` before starting the timed
   work. Inside the deadline, `Request.select!/1` checks the root,
   registers rule packs and validates the selection.
   `Registry` supplies ordered categories, aliases, input kind and fixed
   argument positions. Rules with multiple signatures supply the position
   on the finding. A retired alias can still be looked up for old callers
   without becoming selectable.
2. `Workspace.projects/1` plans one project, or the shared root and ordered
   conventional child applications. No project module is compiled or called.
   Each project has its own short-lived ETS table. Workers attach its options
   and restore the previous context on return. The library bypasses the
   legacy global lock, named collectors and application environment changes.
3. `Program.prepare/2` discovers files and prepares module, lexical, script,
   template, config and dependency inputs. The source parser returns original
   nodes with locations. It associates real comment directives with statements
   and records selected literal coordinates during parsing. The Elixir 1.12
   fallback accepts whole-line directives adjacent to declarations.
   A quoted `use` or `import` inside a helper does not set a role for the
   surrounding module. The parser retains the original quoted expression.
4. `FunctionAnalysis` shares call and pipe indexes for the current definition.
   `Program.Call` retains the original location while computing effective
   arguments for pipes and captures. The checked argument uses zero-based
   indexing. `findings/N` returns data. Compatibility wrappers keep `run/N`.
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
   `Report.render/3` can be called repeatedly. `CLI` owns output and process
   exit. The library returns `{:error, %Sobelow.ScanError{}}` for an invalid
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
`Report.visible/1` selects the display subset.

A rule can run many times. In `report.stats`, `checks_run` counts successful
checks, `checks_reused` counts validated results from a previous scan and
`checks_failed` counts failed invocations. Checking a router with no pipelines
counts as one success per selected custom pipeline rule. There is no pipeline
callback to invoke in that case. A scan with rule failures and no successful
or reused checks fails with exit status 2, even if it parsed files successfully.

`json-v2` includes `projects`, `coverage`, active rule IDs, diagnostics,
policy totals, displayed findings, suppression reasons and review state.
Findings include a project-relative location, historical fingerprints, a
semantic ID and evidence. A template assignment is a link to a render site.
It does not establish that a particular request reached it. Verbose text
and SARIF include available paths. Raw reports, review notes and snapshots
can be sensitive even if a renderer omits source snippets.

For [base and head comparisons](REVIEW.md), `inputs` records the SHA-256 of
the baseline bytes (`null` without a baseline), workspace, script, Mix task
and skip settings, the number of explicit file exclusions and router
selection. A custom router uses a digest of its root-relative path.
Visible `evidence.path_digest` uses the same line-independent digest as the
review entry. It is `null` without a recorded path.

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
- Inline `raw/1` calls now include their argument and call descriptor with
  or without an event path. Older event reviews omitted both. When the
  scanner recognizes one of those IDs, `baseline.aliases` maps the reviewed
  ID to the current one. Review states use the IDs in the submitted file.
  A current review takes precedence. The duplicate count, ordinal and
  evidence checks still apply.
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

Every snapshot scan recomputes cross-file links, selections, rule results, legacy
skips, baseline decisions and exits. This trades potential speed for
simpler invalidation. It can cost more to hash and retain data than to
parse a small project. A snapshot holds source-derived terms for as long
as the caller keeps it.

For a long-lived caller, [incremental analysis](../bench/incremental/README.md) is
a separate opt-in mode. Pass `incremental: true` on the first call and
`incremental: first.incremental || true` on the next. Each project rebuilds
its definition index and validates earlier lookups before replaying caller
evidence. Only built-in function checks with identical inputs can be reused.
See [limits and cancellation](../usage-rules.md#repeated-library-scans).

## Analysis limits

- The flow pass starts at public two-argument controller functions and
  LiveView `handle_event/3` and `handle_params/3` callbacks. It follows a
  subset of calls, branches and data structures. It records the first
  supported path for an argument. When both URL and ordinary request paths
  reach it, `next` retains one of each. The URL path explains the field
  selection without raising confidence on its own.
  Dynamic dispatch, macros, multiple clauses and guards can prevent proof.
  Inspect the confidence and location of each change.
- On `next`, a resolved `Map.take/2` or `Map.drop/2` can retain a field and
  its nested values across a helper or socket assign. Use a list of literal
  atom, string or numeric keys at the call site. A variable, computed list
  or dynamic element leaves the result unknown. A retained request key
  might be absent. An excluded key selects the default of `Map.get/3`,
  returns `:error` from `Map.fetch/2` and prevents a normal return from
  `Map.fetch!/2`. A later `Map.put/3` can write that key again.
  See the [field comparison](EVOLUTION.md#filtering-request-maps).
- The ETF handoff pass makes its own bounded decisions using the shared
  project scope and default argument resolver. Per entry point, the default
  budgets allow five levels of calls, 12 clauses per target, 256 evaluations
  and 256 branch choices. The isolated engine accepts
  [budget overrides](../AGENT_INTEGRATION.md#analysis-limits) up to the
  documented maxima. A path connects the entry point to the original decoder.
  It omits intermediate steps. An annotation on one caller cannot suppress
  a second caller. The review records a digest of the observed paths and
  ignores line numbers in the display variable.
- The flow pass allows 256 helper calls, helper depth 12, 8 alternatives
  per join, 128 fields per shape, field depth 12 and 48 trail steps.
  Independent fields share a container. For example, a map with twelve
  fields that each select one of two tuples stores twelve pairs of choices.
  Matching a tuple tag selects the payload from the same branch and leaves
  the other tuple available to later clauses.
  A filter can track 127 distinct keys alongside the root. Nested values
  and fields retained across filters also count against the shape budget.
  A depth limit leaves the truncated part unknown.
- At a wide join, consecutive atom tags or records with a common constructor
  can share one alternative. Each table holds up to 8 rows and 128 fields
  in source order. Further joins expand and deduplicate these rows before
  grouping them again. Nested choices count toward a separate limit of
  1,024 stored fields per shape (`choice_fields`).
- If the choices still exceed the budget, the first `variants` diagnostic
  for that entry point includes the `operation` and the number of distinct
  alternatives `attempted` before grouping. An unknown value prevents
  the remaining literals from proving a fixed input. Reported analysis
  limits make coverage partial and `--strict` exits 2 after rendering
  findings. Capture expansion is bounded at 255 arguments. The library
  defaults to unlimited runtime. Set `timeout_ms` to bound rule selection
  and analysis. Allow extra time for setup and shutdown. The scanner
  places no overall limit on process memory or file size.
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
and review effort by rule. Synthetic matches alone cannot establish a
better default.
