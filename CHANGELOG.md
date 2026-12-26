# Changelog

## Unreleased

### Findings and existing reviews

  * Fix missing findings on Windows and use project-relative paths for skip
    hashes. Windows users may need to mark skips again if they were created
    with a drive prefix.
  * `Config.Secrets` now checks each literal option, including repeated keys
    after dynamic values or placeholders. A key containing both `password`
    and `secret` produces one finding per occurrence. Reports remain redacted.
  * **Check existing skips when upgrading.** Equal values in a config call
    could share the wrong source line. A corrected line changes both the
    current and legacy skip fingerprints. A skip for the original line can
    still match a finding there. Review any findings that reappear before
    updating `.sobelow-skips`. Separate settings on a single line can still
    share a skip. V2 reviews can reopen when the number of occurrences changes.
  * Handle parenthesized header attributes in `Config.CSP`. Group equivalent
    literal aliases in nested router scopes in `Config.CSRFRoute`. Dynamic
    aliases such as `alias: @prefix` can still resolve differently in Phoenix.
    Honor `check_origin` on a matching Phoenix endpoint even when its name does
    not end in `Endpoint`.
  * Preserve possible LiveView request paths across assignments to an
    unresolved socket. Stop tracking a path when evaluating a map entry
    cannot return. On `next` these changes can affect confidence, reviewed
    evidence and the decision under `--exit`.
  * Resolve aliases in map keys and tuple elements in evaluation order.
    Both engines can report newly recognized calls or drop calls whose
    receiver resolves to a different module.
  * Keep generated Ecto repository functions local to the declaring module.
    Treat a parsed string literal as source data even when it names a file.
    Count graphemes in HEEx brace expression columns while preserving
    historical skip fingerprints. Rebuild older snapshots and incremental
    caches on first use.

### CLI, library and agent integrations

  * Protect reports on both engines. When Windows reports multiple hard links
    without a usable file ID, choose a new `--out` path. The legacy engine now
    replaces report files atomically, reserves settings and skips, and rejects
    `--diff` with `--out`. Move any legacy `out:` setting to the command line.
    Both engines leave the destination out of saved settings.
  * `next` reports a failed scan and exits 2 when checks fail and none
    succeed. Fresh and reused successes still count toward partial scans.
    Reports count failed checks in `stats.checks_failed` when present.
    Reject malformed option and rule pack lists during validation and report
    custom check failures at the discovered file path.
  * `--diff` accepts the missing final newline in saved GitHub and quiet
    reports. Clean legacy scans clear stale output files in both formats.
    GitHub annotations recognize workspace paths reached through symlinks.
  * Keep a comparison's source scan available for paging and explanations.
    For long custom rule IDs, pass the returned `rule_arguments` object to
    `sobelow_rule`. Generated client commands preserve paths starting with `-`.

### Review tools and examples

  * Require the exact baseline bytes when a v2 report includes `inputs`.
    For early v2 reports without that field, the two-file review queue can
    only check IDs and review states. Regenerate the report to verify the
    baseline digest. The comparison tool now exits 2 for malformed data
    and for inconsistent SARIF and v2 coverage.
  * Apply one startup deadline to the entire Lemieux example handshake.
    Reject tool events after a final result and isolate malformed trial
    responses so later trials can run.
  * Protect pre-existing benchmark directories, reject invalid reference
    files and correct the median for even runs. Live Phoenix and HEEx
    workload counts now include both helper functions.

## v0.20.0

The Mix task and escript now use the offline `next` engine by default.
Pass `--engine legacy --private` to use the fallback on a single application.
The minimum supported Elixir version remains 1.12.

**Before upgrading CI**, scan the same project with your previous executable
and 0.20.0. Keep the same skip file, rule selection and exit policy.
Newly covered code and cross-file evidence can change findings, confidence
and exit status. Move any `out:` setting from `.sobelow-conf` to `--out` on
the command line. See the [migration guide](https://github.com/sobelow/sobelow/blob/main/guides/CUTOVER.md)
for a step-by-step comparison.

### CLI, reports and reviews

  * `--save-config` omits the output path. The default engine rejects
    unknown names in `--ignore` and `--only`.
    `--diff` compares the current scan directly. `--mark-skip-all` requires
    a complete scan and writes the existing skip format. Edit historical
    skips one application at a time, separately from v2 baseline actions.
  * `next` grades each checked argument using bounded request paths.
    Helper calls can change confidence. `--threshold` filters display
    while `--exit` considers all unsuppressed findings. Strict partial scans
    render available findings before exiting 2. Empty and failed scans exit 2.
    SARIF marks incomplete runs unsuccessful. Compact and Flycheck results
    follow the report's stable location order, which can change line ordering.
  * Add `--format json-v2`, explicit expiring reviews with `--baseline` and
    `--write-baseline`, and conventional umbrella scans with `--workspace`.
    A review stops suppressing a finding if confidence, evidence basis or
    the observed path changes. The IDs supplement both historical skip formats.
    V2 signature fields have a fixed order across supported OTP versions.
    Reviews from an earlier draft with a different order may appear stale.
    `--include-scripts` also covers top-level script expressions on `next`.
  * Compare base and head reports locally with `tools/review/review.exs --markdown`
    in the source checkout. JSON v2 includes the baseline checksum, source
    selection and the reviewed path digest for visible findings. The
    comparison uses the head scan's CI decision and exits 2 when it cannot
    establish a reliable comparison.
  * Preserve rule names in compact and Flycheck logs, keep the deprecated
    `--with-code` warning on stderr, show check help in `--all-details` and
    reject the retired `Misc.FilePath` check in `--only`.
  * `mix sobelow --verbose` displays each available source-to-sink path above
    the highlighted code snippet, with a file and location for each step.

### Coverage and error handling

  * Keep healthy umbrella children in the report when another child's
    `mix.exs` contains invalid UTF-8. Report invalid UTF-8 in source, EEx,
    application config and lockfiles as parse failures. An invalid
    `.sobelow-conf` returns a configuration error.
  * Count unreadable dependency metadata and dangling links at selected
    source, script and configuration directories as incomplete coverage.
    Missing optional inputs remain valid.
  * Report unreadable directories, link cycles and missing explicitly
    selected routers as incomplete coverage. Account for unreadable umbrella
    children and protect their configuration and skip files from report writes.
    Skip special files without waiting for a writer. Discover HTML templates
    in both `web` and `lib`.
    An ancestor named `mix/tasks` no longer excludes the project.
  * Include `defimpl` and `defprotocol` beside ordinary modules. This can
    add findings without shifting existing line numbers. A nested implementation
    now owns its calls so its enclosing function does not report them again.
    Quoted `use` and `import` declarations in web helpers no longer assign
    the caller's role to the helper. This can lower confidence on those helpers.
  * Recognize direct Phoenix controller, router and endpoint declarations.
    A single file can contribute both a router and an endpoint. Treat the
    supplied root as a literal directory even when its name contains glob
    characters. These fixes can expose previously missed findings.
  * Bound capture argument expansion and stop cyclic app attribute lookup.
    Omit verbose TLS snippets for configuration statements to avoid displaying
    neighboring credentials. Preserve the original nodes for historical hashes.
  * Keep configuration values and adjacent settings out of verbose
    `Config.Secrets` findings. Existing secret fingerprints still match.
  * Read `# sobelow_skip` from comments without rewriting strings or invalidating
    source. Trailing comments cannot suppress the next declaration.
  * Restore function-level `# sobelow_skip` comments above `@doc`, `@impl`,
    `@deprecated`, and matching `@spec` annotations. Previously suppressed
    findings could reappear under `--skip` and cause CI to exit with a failure.
  * Handle unrelated router calls and check HTML acceptance regardless of plug
    order. Unparseable configuration produces a diagnostic without an HTTPS
    conclusion. This can change reported findings.

### Cross-file analysis

  * SARIF file traversal and SQL query/stream findings can trace request data
    through assignments, helper arguments and returns, and statically resolved
    project modules. The analysis tracks map fields, tuple positions and
    branches to the checked path or SQL text argument.
  * LiveView `handle_params/3` can trace a URL field through a project helper
    to an existing file or SQL finding. SARIF and verbose text show the field,
    including fields bound in a callback pattern. Finding locations, confidence
    and skip fingerprints stay unchanged.
  * SARIF XSS findings link controller render assignments to matching `raw`
    calls in templates. LiveView findings can also trace an event payload
    through an assign on the returned socket to its use in inline or colocated HEEx.
  * Keep independent field choices separate during flow analysis, including
    nested maps and tuples. Matching a branch keeps its tag and payload
    together. This can change request paths, confidence and strict exits
    while preserving finding locations and both historical skip hash inputs.
    When branches still exceed the flow budget, the diagnostic identifies
    the operation and number of alternatives. A truncated set of branches
    cannot establish that an argument is a fixed literal.
  * On `next`, follow statically selected `Map.fetch!/2` fields and distinguish
    LiveView event paths from plain expressions in external templates. This
    can change confidence, review status and CI exits. The refinement keeps
    the reported source locations and both historical skip hash inputs.
  * Trace fields through `Map.take/2` and `Map.drop/2` with literal key lists
    on `next`. A retained field can explain a controller or LiveView path.
    An excluded key can establish a fixed `Map.get/3` default. Runtime lists
    remain unresolved. These changes can reopen reviews and change CI exits
    without moving findings or changing either historical skip hash.
    Inline LiveView event paths now include the checked argument and call.
    Their v2 IDs can change. Existing reviews still apply when the evidence
    matches, with old IDs linked to current IDs in `baseline.aliases`.
  * `Misc.BinToTerm` can now report unchecked request-controlled ETF handoffs
    through bounded, statically resolved helpers across scanned project files.
    Findings retain the decoder's source location, rule ID and skip fingerprint.
    A warning identifies unfinished paths.
    Detection does not depend on verbose or SARIF flow rendering. This may
    produce additional findings and change confidence-based CI exit results.
    Absence of a finding is not proof of resource safety.
  * Both engines run the project phase of `Misc.BinToTerm`. On `next`,
    a single decoder finding can show multiple request entry points.
    A new caller reopens a review. An incomplete handoff analysis returns
    a partial report, which exits 2 under `--strict`. LiveView URL evidence
    alone leaves confidence unchanged, including in shared helpers.
  * Scope cross-file `Misc.BinToTerm` analysis to request entries that
    can reach a relevant decoder. Follow terminating literal recursion
    and resolve simple constant defaults without invoking project code.
    This can surface new handoffs and remove unrelated coverage warnings.
    JSON v2 limit diagnostics identify the entry, reason and numeric
    bound when available. The isolated engine accepts per-entry ETF
    budgets. Existing limits and historical fingerprint inputs are unchanged.

### Library, performance and rule packs

  * `Sobelow.scan/1` provides an isolated library API. `Sobelow.run/0` keeps
    its existing behavior. All 47 active checks keep their `run/N` entry
    points, names and SARIF IDs.
  * Support optional caller-owned snapshots for repeated library scans.
    Each scan rechecks bytes, rebuilds links, runs checks and applies the
    current policy. Snapshots can retain sensitive project data.
  * Add opt-in `incremental: true` to `Sobelow.scan/1`, the standalone
    language server and the ElixirLS compiler. Reuse validated caller
    evidence and function checks across edits. Bound the returned cache
    with `max_cache_bytes`. Library scans also accept `timeout_ms` and
    support discarding a pending scan with `Sobelow.cancel/1`.
  * Reduce peak memory in the default engine by keeping source syntax,
    lexical scopes and snapshot artifacts compact between analysis phases.
    Older snapshots are rebuilt on first use.
  * Let library callers opt into experimental precompiled [rule packs](RULE_PACKS.md)
    for function, template and Phoenix pipeline checks. The scanner validates
    names and version requirements, and records failures in scan coverage.
  * Dispatch template and router checks by registered input. Template check
    invocations are counted per file, including files without `raw` expressions.
    Checks can keep their own confidence decisions alongside request traces.

### Editor and agent integrations

  * Add an opt-in `:sobelow` Mix compiler for ElixirLS and an escript
    language server, `sobelow --lsp`. Both update unopened files on save,
    show cross-file evidence and report incomplete coverage. See the
    [editor guide](EDITOR.md) for setup. Parse diagnostics now include
    line and column when available. Finding locations and skip hashes
    are unchanged by the editor integration.
  * Add `Sobelow.Report.compare/2` and [offline task verification](AGENT_INTEGRATION.md).
    Compare observed paths, confidence and review state for active and
    suppressed findings. Keep the task decision separate from the CI exit.
  * Add five read-only operations in `Sobelow.Agent`, with scoped references,
    bounded evidence and remediation guidance for every built-in rule.
    Changes from task start include the advisory decision for the complete
    comparison. Changes and explanations include the exact arguments
    for inspecting and rechecking the affected occurrence.
    `--details` accepts a stable rule ID or name and supports
    JSON output. Both the Mix task and escript exit 1 on an unknown rule.
  * Ship an opt-in Sobelow skill for UsageRules. The escript provides a
    local task runner protocol (`--agent`) and an optional read-only
    MCP server (`--mcp`). Both require an operator-selected root.
    Generate a configuration for Lemieux, Codex, Claude Code or VS Code
    with `--mcp-config`. The Python reference runner can launch a CLI
    assistant and reports task failure separately from the scanner result.
  * Add saved-file feedback with `Sobelow.Agent.Watch`. Agent sessions
    can opt into bounded incremental reuse with `max_cache_bytes`.
    Repeated requests can reuse a result after revalidating the input
    contents, directory listings, links and review settings.
    Under cache pressure, feedback can keep validated check results
    without repeatedly packing syntax that did not fit.
    Path changes identify the first differing step when possible.
    Task start and completion checks always run fresh analysis.
  * Allow unselected links to regular files within the verification root.
    Retargeting a link invalidates a saved decision. Linked source inputs
    and directories still block verification.

### Contributor tools

  * Organize source checkout utilities by purpose. See the
    [contributor guide](https://github.com/sobelow/sobelow/blob/main/guides/README.md)
    for the new paths under `tools/`, `examples/` and `test/integration/`.
    The scanner benchmark now starts at `bench/scanner/scan.exs`.

## v0.19.0

New checks and expanded ZIP callback analysis can produce additional findings and
change confidence-based CI exit results. Existing finding locations and skip
fingerprints are preserved. The minimum supported Elixir remains 1.12.

  * Enhancements
    * Add narrow `DOS.Regex` findings for dynamic pattern compilation, omitting
      direct escaped inputs. Fixed-pattern complexity and matching calls are
      outside the initial scope; absence of a finding does not imply safety.
    * Add `DOS.CompressedFile` to connect local compressed-file opens, including
      piped opens, with full IO reads. Findings point at reads and retain the
      originating path label. Captured outer handles stop being tracked across
      open callbacks; callback device tracking remains local.
    * Add narrow `DOS.XML` findings for explicit entity-expansion and external
      loading options. Default-only calls are not treated as unsafe or safe;
      option support is runtime-specific. Bounded XML experiments distinguish
      entity rejection from unsupported options and verify duplicate precedence.
    * Extend `DOS.Zip` to inline `:zip.foldl/3` callbacks that directly invoke
      the entry-content accessor before any rebinding. Metadata-only callbacks
      are omitted. New findings point at the enclosing fold call; existing
      locations and skip fingerprints are unchanged.
    * Clarify compressed ETF and decoded-memory risks in `Misc.BinToTerm` help.
      Decoder protections, detection boundaries and fingerprints are unchanged.
    * Add `DOS.Tar` for dynamic Erlang TAR extraction inputs, including compressed
      and selected-entry extraction. Runtime-specific limits require review.
    * Add `DOS.Zip` for potentially unbounded extraction through Erlang ZIP APIs.
      Dynamic archive inputs and handles are reported conservatively; literal
      inputs, metadata-only operations and archive creation are omitted.
      Declared-size checks do not suppress findings.
    * Add `DOS.Decompression` for dynamic input to unbounded zlib decompression
      APIs. Compression and bounded-output primitives are omitted; input chunking
      and post-decompression size checks do not suppress findings.

## v0.18.1

  * Bug fixes
    * Prevent bracket access on fields and anonymous calls from leaking AST tuples
      into finding labels and aborting scans, including interpolated input to
      module-name, atom, compilation and file-selection checks. Chained brackets
      retain their original input labels, including `conn.params` confidence.
      Existing finding source locations and skip fingerprints are unchanged.

## v0.18.0

  * Enhancements
    * Add the Crypto category with WeakHash and WeakCipher checks for literal
      algorithm choices, including Erlang's streaming MD5 initializer.
    * Add `Config.TLSVerify` to report disabled TLS certificate verification
      in scanned source and production configuration, including both Hackney
      insecure option forms. Server and unknown SSL roles receive low confidence.
      TLS skip fingerprints include the original call AST.
    * Add `DOS.Consult` for dynamic file selection in `:file.consult/1` and
      `:file.path_consult/2`, which can create atoms from untrusted term files.
    * `Misc.BinToTerm` reports Erlang calls with explicit `:safe` options at
      medium confidence instead of high, changing `--exit high` behavior.
      It also reports Plug's non-executable decoder without proven `:safe`.
      Existing finding IDs, source locations, and skip fingerprints are preserved.
    * Add RCE.File for dynamic file selection in Erlang eval and script APIs,
      including search paths, pipes and captures.
    * The new file-selection and cryptography checks resolve explicit Erlang
      imports, including pipes, captures and import arity restrictions.
    * Add `DOS.ModuleConcat` for dynamic module-name atom creation through
      `Module.concat/1,2`, including aliases, imports, pipes and captures.
    * Extend `DOS.BinToAtom` to interpolated atom word sigils (`~w(...)a`).
      Existing atom-interpolation findings, IDs and fingerprints are preserved.
    * Add `RCE.Compile` for dynamic source, ASTs and file selection in
      `Code.compile_string`, `compile_quoted`, `compile_file` and `require_file`.
    * Add `Crypto.WeakSignature` for explicit MD5 and SHA-1 digest selections
      in Erlang crypto and public-key signature APIs.
    * Add `Config.WeakTLS` for explicit legacy SSL, TLS and DTLS protocol
      selections, sharing source discovery, skips and TLS option parsing with
      `Config.TLSVerify` without changing existing TLS finding fingerprints.

  * Bug fixes
    * Retain imported sinks in pipes without parentheses and parameter labels
      inside constructed ASTs. Qualified Kernel atom-word sigils are detected.
      These patterns can produce new findings; existing locations and skip
      fingerprints are unchanged.
    * TLS checks resolve explicit SSL and Hackney imports within their scope,
      retaining low confidence for imported SSL server calls. Literal TLS
      options and weak versions in cons lists and concatenations are retained.

## v0.17.0

  * Enhancements
    * `DOS.ListToAtom` now also reports `:erlang.list_to_atom/1`, including
      piped calls, matching how `DOS.BinToAtom` covers `:erlang.binary_to_atom`.
    * Add `--only` to run a chosen set of checks or categories, e.g.
      `mix sobelow --only XSS.Raw,SQL`. It takes the same names as `--ignore`,
      which still applies on top. Unknown names fail the run instead of
      scanning nothing. `.sobelow-conf` accepts `only:` and `--save-config`
      records it.
    * Add `DOS.DecodeAtoms` for dynamic input decoded with atom-creating options
      in Jason, Poison, and YamlElixir string readers.

  * Bug fixes
    * `XSS.SendResp` recognizes literal attachment headers on the same response
      connection for PDF and XML downloads. Uncertain or overridden headers,
      HTML, and SVG continue to report. Header state no longer leaks between
      conditional branches; this can expose previously missed findings.
      Existing finding locations and skip fingerprints remain unchanged. (#55)
    * Checks now retain tainted variables in interpolated string sigils and
      piped capture arguments such as &1. These patterns can produce new
      findings; existing call locations and skip fingerprints are unchanged.
    * Unrelated application-level config no longer causes Config.HTTPS to
      report a secure endpoint as missing HTTPS. Explicit app-level transport
      settings and separate endpoint checks remain supported. (#56)
    * Lockfile dependency advisories now read lockfiles in the format Mix
      writes. Mix's `"plug": {...}` keys parse as atoms, so the lookup never
      matched and every advisory check passed silently whenever `deps/` was
      absent. Parsing the lockfile also no longer prints a "found quoted
      keyword" warning per dependency.
    * `CI.OS`, `Misc.BinToTerm` and `DOS.BinToAtom` now detect calls made
      through explicit Erlang imports, such as `import :os, only: [cmd: 1]`
      followed by `cmd(input)`.

## v0.16.0

  * Bug fixes
    * `XSS.Raw` no longer reports calls to a benign local `raw` helper with the matching
      arity, including defaults, guards, pipes, captures, and inline HEEx. Local
      definitions stay within their module; qualified Phoenix calls and
      implicitly imported template helpers retain detection. Helpers returning
      dynamic `{:safe, value}` output or wrapping another `raw` call retain
      their caller's original findings, locations, and fingerprints. (#44)
    * `XSS.SendResp` now recognizes `put_resp_header(conn, "content-type", type)`
      on the response connection, including piped, aliased, nested, and assigned
      calls. HTML, SVG, malformed, and unknown types still report; other XML
      and PDF document types retain low-confidence findings. Discarded, later,
      unrelated, locally shadowed, or ambiguously imported setters cannot
      suppress findings. Known unrelated response headers retain the connection's
      content type, and MIME parameters do not change its classification. (#45)
    * `XSS.Raw` now respects explicit imports of unrelated `raw` helpers. Unknown
      raw macros and delegates retain detection. Older inline lexical contexts
      without local-signature metadata remain supported.
    * Invalid project roots, roots with no scannable source files, invalid scan
      options, and unwritable output files now fail with actionable errors.
    * Repeated scans in the same VM now start with fresh findings, template, and
      skip state. Malformed sources and templates are skipped with a warning in
      non-strict mode, and unreadable files are skipped with a warning.
    * Dynamic socket options, literal statements in router pipelines, and access
      on a literal keyword list no longer abort scans. Unknown socket options
      produce low-confidence findings.
    * `XSS.SendResp` now follows the connection passed to each response and its
      content type before that sink. Later or discarded setters cannot suppress
      an earlier finding, and rebindings in branches, patterns, callbacks,
      generators, and call arguments cannot borrow another connection's content
      type. Unchanged bindings, pins, guards, and explicit setters retain their
      existing handling.
    * HTTPS and HSTS checks now use effective settings for the scanned application
      and each endpoint, including ordered overrides and nested keyword merges.
      One endpoint cannot satisfy another's settings. Dynamic and conditional
      settings produce low-confidence findings. Empty CSP policies are reported.
    * Enabled sockets now inherit endpoint origin settings from base, production,
      and runtime configuration, including `socket/2` and `websocket: true`.
      Explicit socket overrides retain precedence, and
      disabled WebSockets remain excluded. Defaults are isolated to each endpoint
      module. Origin allowlists and `:conn` are recognized; an enabled CSRF check
      lowers confidence when origin checks are disabled.
    * HEEx comments and script/style text no longer change brace-interpolation
      scope or introduce findings from literal markup. The
      `phx-no-curly-interpolation` directive is recognized as an attribute name;
      the same text inside another attribute's value cannot suppress findings.
      Inline columns account for sigil prefixes and heredoc indentation.
    * Module-local `use` and `import` declarations now apply only to their own
      module. Named captures and inline HEEx retain lexical aliases and import
      selections, including renamed aliases and imported arity restrictions.
    * Lockfile dependency advisories now require the Hex package name to match
      the checked dependency, preventing false advisories for package aliases.
      Missing or nonliteral versions no longer abort scans.
    * Explicit router paths now resolve relative to `--root`. SARIF locations
      are relative to the scan root, or use file URIs for external files. Reserved
      filename characters, including `#`, `?`, `%`, and `:`, are percent-encoded.
      JSON filenames and skip fingerprints are unchanged.
    * SARIF's `Vuln.CookieRCE` rule name now matches its existing result type and
      rule ID. Unknown finding types receive a null rule ID instead of raising.
      `Config.CSRFRoute` is now listed in `mix help sobelow`.
    * Optional version checks now verify TLS certificates and hostnames when a
      trusted CA store is available, and tolerate malformed responses, cache,
      filesystem, and network failures. OTP 24 skips the notification because
      it has no built-in CA-store API.
  * Enhancements
    * Added a `github` output format for GitHub Actions workflow annotations,
      with confidence levels and repository-relative finding locations.
    * Added detection of raw output in HEEx files and inline `~H` sigils,
      including body and attribute expressions, legacy EEx, qualified and piped
      `Phoenix.HTML.raw` calls, nested sigils, and Elixir comments. Controller
      renders are correlated with embedded `*_html` templates. Brace
      interpolation is disabled in script/style bodies and regions marked with
      `phx-no-curly-interpolation`. Invalid expressions warn and are skipped, or
      exit 2 under `--strict`.
    * Added static resolution of renamed and grouped aliases, nested module
      inheritance, function-local imports, and `only`/`except` arity selections.
      Confidence grading follows direct local aliases before a sink. Calls
      retain their original ASTs, and implicit Phoenix controller imports retain
      their historical detection.
    * The existing fixed set of `Vuln.*` dependency advisories can now read literal
      Hex versions from `mix.lock` when `deps/` is unavailable, without evaluating
      project code.
    * Added `--include-mix-tasks` and `--include-scripts` to opt into additional
      source paths, and `--summary` to print file counts on stderr. SARIF now
      includes invocation warnings and uses the published OASIS schema URL.
    * `.sobelow-conf` saves and sorted skip rewrites are now atomic, preserve Unix
      permissions, and follow symlinks. Unreadable existing skip files are
      preserved and produce an actionable error. `--legacy-skips` retains the
      existing append behavior.
    * Improved scan speed with shared function call, pipe, parameter, and
      confidence analysis; incremental HEEx delimiter parsing; combined
      file/module metadata extraction; bounded, ordered file preparation; and
      smaller lexical contexts with compatible lookup paths on older OTP.
    * Batched finding and fingerprint updates, retaining each function source
      once per batch. Quiet output and exit status use confidence counts, and
      repeated reports reuse sorted results. Scan settings, enabled checks,
      paths, skip lookups, and relevant template snapshots are reused, with
      per-worker cache counters to avoid contention. Source, AST, lockfile, and
      dependency-version caches are released when the scan finishes or fails.
      Existing public finding-log results and output formats are preserved.
  * Testing
    * Expanded regression coverage for output and verbose highlighting, advisory
      boundaries, configuration uncertainty, atomic writes, source edge cases,
      and scan/lexical context restoration. Added failing regressions and safe
      controls for Copilot and adversarial review findings.
    * Added release 0.15.0 fixtures for JSON/SARIF output, rule IDs, fingerprints,
      and both historical skip formats. Exact fingerprint assertions run on the
      captured parser family; output/rule contracts and generated skip round
      trips run across the supported matrix. Independent release column captures
      qualify older parsers, and highlighting follows each runtime's printer.
    * Added compatibility coverage for all 70 pre-extraction public function and
      arity pairs on `Sobelow` and Sobelow.Parse, including traversal callbacks
      and default arities.
    * Expanded benchmarks to seven workloads and quiet/JSON/SARIF output, with
      complete finding and output comparisons, reduction counts, and separate
      sampled VM memory. Methodology, measurements, and limits are documented in
      `bench/README.md`; the benchmark entry point is `bench/scanner/scan.exs`.
    * Raised line coverage from 85.2% to 98.5%, with a 98% gate on the newest CI
      runtime. Coverage excludes only the test harness, documentation-only legacy
      module, and developer diff helper. Fixtures are ignored by test discovery.
    * Isolated named processes and application configuration in legacy tests to
      prevent order-dependent failures on older Elixir versions. Version-check
      cache, response, and TLS-option tests make no network requests.
    * CI builds and smoke-tests the escript on every supported Elixir/OTP
      combination, including exit codes; strict Credo runs on every entry.
  * Misc
    * Split scan discovery, execution, skip-file persistence, and version checks
      into focused internal modules. Shared AST helpers now live in source,
      metadata, calls, variables, and template modules, with the existing
      `Sobelow` and Sobelow.Parse entry points preserved.
    * Consolidated duplicate matchers and worker setup, reused relative-path
      handling, and shortened stale comments. Updated contributor and usage
      guidance to document the new module boundaries and scan options.

### Upgrade notes

  * **Newly supported unsafe patterns can produce additional findings.** HEEx,
    inline templates, lexical resolution, response rebindings, and configuration
    fixes can reveal previously missed sinks. Corrected lockfile package matching
    can remove false dependency advisories.
  * **Invalid invocations and failed output writes now fail explicitly.** Check
    project roots, scan options, and output permissions if an invocation previously
    exited successfully without scanning or writing its report.
  * Existing check names, finding types, CLI flags, JSON finding fields, original
    ASTs, existing finding locations, and current/legacy fingerprint calculations
    are preserved. SARIF artifact paths are corrected as described above. The
    minimum supported Elixir version remains `~> 1.12`.

## v0.15.0
  * Bug fixes
    * `Config.Secrets` no longer crashes the scan when a secret is written as
      anything other than a plain double-quoted string. Heredoc values and values
      containing escaped quotes previously raised a `MatchError` and aborted the
      entire run. These secrets are now reported, using the line of the enclosing
      `config` call.
    * A corrupt or unreadable version-check cache file no longer aborts the scan.
      Sobelow previously printed "This does not appear to be a Phoenix application"
      and exited **0** — a CI gate could pass having scanned nothing.
    * `--strict` now reports syntax errors instead of raising. It has been broken
      since Elixir 1.13 changed the error shape returned by
      `Code.string_to_quoted/2`. Errors are now reported as `file:line:column:`.
    * A template that cannot be parsed is now skipped (or reported under
      `--strict`) rather than aborting the scan with an `EEx.SyntaxError`. The
      error now names the offending template instead of `nofile`.
    * A malformed `.sobelow-conf` now produces an actionable message instead of a
      raw `MatchError` stacktrace. This mattered more since v0.14.1 began reading
      the file automatically.
    * An empty, whitespace-only, or comment-only `.sobelow-conf` is now read as
      no options rather than aborting the scan. Such a file parses to an empty
      block instead of a keyword list, so it originally crashed with a
      `FunctionClauseError` and then, once that was fixed, exited 1 with a
      configuration error. Since the file is read automatically, a stray
      `touch .sobelow-conf` or a truncated write was enough to break every scan
      in a project. Contents that cannot be interpreted are still an error.
    * `--save-config` now stores `ignore_files` relative to the project root.
      Absolute paths were previously baked into `.sobelow-conf`, breaking the
      committed file on every other machine and in CI.
    * `Config.Secrets` now reports the line of the secret itself when a `config`
      call spans multiple lines. The line search compared a tuple against an
      integer, so it never worked as intended.
    * An unwritable `~/.sobelow` no longer fails a scan.
    * Fixed a string-interpolation typo that rendered dot-access variables as
      `conn.${atom_to_string(field)}`.
    * `.sobelow-conf` keys are now genuinely sorted alphabetically.
    * A `.sobelow-conf` can no longer stop Sobelow from scanning. `--save-config`
      wrote `version` into every file it generated, so
      `mix sobelow --version --save-config` produced a committed file that made
      every later run print the version and **exit 0** — a CI gate reading that
      as a clean scan. `version`, `details`, `all-details`, `save-config`, and
      `diff` choose what Sobelow does rather than configure a scan, and are now
      accepted on the command line only. One in the file is ignored, with a
      warning when it would have changed anything. `version` is no longer
      written to the file in the first place.
    * `# sobelow_skip` comments are no longer thrown away over whitespace. The
      pattern demanded exactly one space after the `#` and exactly one before
      the list, so `# sobelow_skip["XSS.Raw"]`, `#  sobelow_skip ["XSS.Raw"]`,
      and `# sobelow_skip [ "XSS.Raw" ]` were all ignored — silently, and
      indistinguishably from a skip that had simply not applied. Spacing around
      the marker, inside the list, and around commas is now irrelevant.
    * `SQL.Query` no longer reports a project's own `query/1` as SQL injection.
      An unqualified `query`/`query!` call was matched regardless of what it
      referred to, so every call to a local function that happened to carry one
      of those very ordinary names produced a finding. The unqualified form is
      now only considered in a file that has `import Ecto.Adapters.SQL` or
      `use Ecto.Repo` — the two ways the bare name can actually reach Ecto.
      Qualified calls, such as `Repo.query/1` and `Ecto.Adapters.SQL.query/3`,
      are unaffected.
  * Enhancements
    * Added `--no-router`, for scanning a project that has no Phoenix router.
      Sobelow warned that it could not find one and offered no way to silence it,
      which was noise for plain Elixir libraries. It is shorthand for
      `--router :none`, which can also be set in `.sobelow-conf` as
      `router: :none`. The router-dependent checks are skipped either way.
    * `.sobelow-skips` is now written in sorted order, so regenerating it after
      fixing or adding a finding produces a small diff instead of reshuffling the
      file. Entries sort by type, file, and line number — numerically, so line 10
      follows line 9 rather than line 1. The whole file is sorted, not just the
      newly added entries, so the ordering holds however many times it is
      regenerated. Comments and pre-v0.14 bare-fingerprint lines are preserved.
      Pass `--legacy-skips` for the previous append-only behaviour, which never
      rewrites lines it did not add.
    * `# sobelow_skip` comments now work on Phoenix router pipelines, not just
      functions. This makes `Config.CSRF`, `Config.Headers`, and `Config.CSP`
      suppressible per pipeline instead of only via `--mark-skip-all`, so an API
      pipeline that legitimately has no `:protect_from_forgery` can be annotated
      in place. Listing the parent `Config` module skips every Config check on
      that pipeline. As with function-level skips, this only takes effect under
      `--skip`.
    * A `# sobelow_skip` comment that cannot be read now warns on stderr, naming
      the file and line, instead of being dropped without a word. Single quotes
      and a list broken across several comment lines are still not accepted, but
      they now say so rather than leaving you to wonder why the finding came
      back.
    * `--private` now skips the version check entirely rather than still writing
      the cache file. It makes no network requests and touches no files outside
      the scanned project.
    * `SOBELOW_HOME` is now documented, and is treated as the *directory* holding
      the version-check cache.
    * Added `usage-rules.md`, following the `usage_rules` convention, so projects
      using AI coding assistants can pull Sobelow's guidance into their agent's
      context with `mix usage_rules.sync`. It is shipped in the Hex package.
    * Added `AGENTS.md` documenting the checker-module contract for contributors.
    * Added support for Elixir v1.20.x.
  * Testing
    * Added an end-to-end test harness (`Sobelow.ScanCase`) that runs full scans
      against fixture applications under `test/fixtures/apps`, plus regression
      coverage for every bug above. Line coverage went from 29% to 67%.
    * Added coverage for CLI option parsing, `.sobelow-conf` precedence, `--exit`
      and `--threshold` mapping, and the `json`/`sarif`/`quiet`/`txt` renderers.
    * Added end-to-end coverage for pipeline-level `# sobelow_skip` comments, and
      unit coverage for how skips associate with pipelines in the AST.
    * `Sobelow.ScanCase.temp_fixture_file/3` now restores a committed fixture's
      original contents instead of deleting the file, so a test can vary a
      checked-in fixture without destroying it.
  * Misc
    * Replaced the deprecated `:preferred_cli_env` project key with `def cli`.
    * Bumped `credo` to `~> 1.7.19`; 1.7.12 crashed on Elixir 1.20.
    * Removed a dead Elixir 1.5 version guard and fixed an always-true conditional
      in the SARIF renderer.

### Upgrade notes

  * **`Config.Secrets` line numbers may change** for `config` calls that span
    multiple lines, and for files where the same secret value appears more than
    once. Finding fingerprints include the line number, so any affected
    `.sobelow-skips` entries will stop matching and those findings will resurface.
    Re-run `mix sobelow --mark-skip-all` if you rely on a committed skip file.
  * **Secrets that previously crashed the scan are now reported.** If a heredoc or
    escaped-quote secret exists in your config, you will see new findings where the
    scan previously failed outright.
  * **`SOBELOW_HOME` semantics changed** from "path to the cache file" to "directory
    holding the cache file". The previous behaviour raised a `MatchError` for the
    natural usage, so this is unlikely to affect anyone.

## v0.14.1
  * Enhancements
    * Implicitly use `.sobelow-conf` if detected in the root directory rather than
      require `--config` switch. The `--no-config` switch is still supported to
      prevent any settings from being read in from the file if needed.
    * Added guidance for `warn_if_outdated` option in mix deps
    * Added support for Elixir v1.19.x
  * Bug fixes
    * Handled extra config options for app releases in mix.exs
    * Properly handle the use of CLI switches and config file settings in the same run.
      These would previously clobber each other in unapparent ways leading to
      confusing behavior. CLI switch take precedence.
    * `.sobelow-conf` now sorted alphabetically
    * Fix edwarning from zero argument functions
    * Fixed broken skip funcationality
    * Fixed broken GitHub Actions CI
  * Misc
    * Typo fix

## v0.14.0
  * Removed
    * Support for minimum Elixir versions 1.7 - 1.11 (**POTENTIALLY BREAKING** - only applies if you relied on Elixir 1.7 through 1.11, 1.12+ is still supported)
  * Enhancements
    * Added support for multiple variations of `SQL.query()`
    * Added support for `System.shell` command introduced in Elixir v1.12
    * Ignore runtime config during `Config.HSTS`
    * Updated developer dependencies (`ex_doc` & `credo`)
  * Bug fixes
    * Fixed `is_endpoint?` error in main
    * Fixed findings normalization bug
    * Fixed truncation error
  * Misc
    * GitHub Actions test matrix updated (hence the large drop in support for old Elixir versions)
    * Addressed compiler warnings from Elixir v1.18.x
    * Moved from `master` branch to `main`

## v0.13.0
  * Removed
    * Support for minimum Elixir versions 1.5 & 1.6 (**POTENTIALLY BREAKING** - only applies if you relied on Elixir 1.5 or 1.6, 1.7+ is still supported)
  * Enhancements
    * Fixed all `credo` warnings
    * Implemented all `credo` "Code Readability" adjustments
    * Took advantage of _some_ `credo` refactoring opportunities
    * Added (sub)module documentation that was missing for some vulnerabilities and unified presentation of others
  * Bug fixes
    * Fixed `--details` / `-d` not displaying correct information
    * Fixed incompatibility issue with Elixir 1.15
  * Misc
    * Added `mix credo --strict` to project
    * Improvements to GitHub CI
      * Hex Audit
      * Compiler Warnings as Errors
      * Checks Formatting
    * Added helper `mix test.all` alias

## v0.12.2
  * Bug fixes
    * Removed `:castore` and introduced `:verify_none` to quiet warning and unblock escript usage, see [#133](https://github.com/nccgroup/sobelow/issues/133) for more context on why this is necessary

## v0.12.1
  * Bug fixes
    * Lowered required version of `:castore` to remove upgrade path issues
    * Reconfigured `:verify_peer` to _actually_ use CAStore and remove warning

## v0.12.0
  * Removed
    * Support for minimum Elixir version 1.4 (**POTENTIALLY BREAKING** - only applies if you relied on Elixir 1.4, 1.5+ is still supported)
  * Enhancements
    * Adds support for HEEx to XSS.Raw
    * Adds `--version` CLI flag
    * README Improvements
      * Umbrella App usage
      * Clearer installation process
      * Layout changes
    * Updated dependencies
  * Bug fixes
    * Adds to_string() to exit_on
    * Sets SSL opt verify_peer in version check
    * Reworks `-v, --verbose` printing to not use the now deprecated `Macro.to_string/2`
  * Misc
    * Allows atom values for threshold in config file
    * Uses SPDX ID for licenses in mixfile
    * Fixed typo

## v0.11.2
  * Enhancements
    * Simplify `--flycheck` output to align with expected format

## v0.11.1
  * Enhancements
    * Sarif output with `--out` flag
    * `--strict` flag, which throws compilation errors instead of suppressing them.

## v0.11.0
  * Enhancements
    * Sarif output for GitHub integration
    * `--flycheck` flag, which reverses output of `--compact`
  * Bug fixes
    * Non-compiling files now return an empty syntax tree instead of
    causing Sobelow errors.
    * Command Injection finding description are properly formatted
  * Misc
    * If you use Sobelow as a standalone utility (i.e. not as part of
    a Phoenix application), you now need to install as an escript with
    `mix escript.install hex sobelow`.
    * Custom JSON serialization replaced with Jason.

## v0.10.6
  * Bug fixes
    * Handle nil `config` case

## v0.10.5
  * Misc
    * Update code to clean up deprecation warnings

## v0.10.4
  * Enhancements
    * Sobelow is now smarter about cross-site websocket hijacking
    * Update URL for CSRF description

## v0.10.3
  * Bug fixes
    * Fix directory structure issue in umbrella applications
    * Handle function capture edge cases

## v0.10.2
  * Bug fixes
    * Fix a format error in JSON output encoding

## v0.10.1
  * Bug fixes
    * Sobelow will use ".sobelow-skips" instead of ".sobelow" in your root directory for `--mark-skip-all`

## v0.10.0
  * Enhancements
    * Sobelow now uses "~/.sobelow/sobelow-vsn-check" for update checks
    * The ".sobelow" file in your project root is for `--mark-skip-all` only

## v0.9.3
  * Enhancements
    * Improved checks for all aliased functions

  * Bug Fixes
    * JSON output for Raw findings is now properly normalized
    * `send_download` correctly flags aliased function calls
    * `send_download` now correctly flags piped functions

## v0.9.2
  * Bug Fixes
    * Fix error that resulted from redefining imported functions

## v0.9.1
  * Bug Fixes
    * Revert umbrella app recursion

## v0.9.0
  * Enhancements
    * Add `--mark-skip-all` and `--clear-skip` flags
    * New CSRF via action reuse checks
    * Sobelow can now be run in umbrella apps

  * Bug Fixes
    * Fix an error when printing some kinds of variables

## v0.8.0
  * Enhancements
    * Improve output consistency
        * All JSON findings contain `type`, `file`, and `line` keys
        * "Line" output now refers directly to the vulnerable line
        * Default output headers have been normalized

    **Note:** If you depend on the structure of the output, this
    may be a breaking change. More information can be found at
    [https://sobelow.io](https://sobelow.io).

## v0.7.8
  * Enhancements
    * Add `--threshold` flag
    * Add module names to finding output

  * Deprecations
    * File/Path check has been deprecated

  * Bug Fixes
    * Fix inaccurate CSRF details

## v0.7.7
  * Enhancements
    * Add check for insecure websocket settings

  * Bug Fixes
    * Accept module attributes for application name

## v0.7.6

  * Bug Fixes
    * Fix issue that suppressed output options when config files were in use

## v0.7.5

  * Misc
    * Sobelow will now only halt when `--exit` flag is used

## v0.7.4

  * Bug Fixes
    * Log hardcoded secrets for txt output

## v0.7.3

  * Misc
    * Tweaks to `--out` flag.

## v0.7.2

  * Enhancements
    * Add router path to config findings
    * Add `--out` flag for writing to file

## v0.7.1

  * Enhancements
    * Improved handling of JSON format
    * Additional checks for File functions

## v0.7.0

  * Enhancements
    * Improved handling of vulnerabilities within templates.

  * Bug Fixes
    * Sobelow no longer incorrectly flags :binary `send_download` functions.

## v0.6.9

  * Enhancements
    * Improve template parsing and validation.
    * Support multiple routers, and improve route discovery.

  * Misc.
    * Update language for missing directory.

## v0.6.8

  * Bug Fixes
    * Fix bug in the handling of certain piped functions.
    * Revert not/in update that broke Elixir 1.4 compatibility.

## v0.6.7

  * Enhancements
    * Remove banner print from JSON format.

  * Bug Fixes
    * Fix error that occurred with certain function names in JSON format.

## v0.6.6

  * Enhancements
    * Add check for directory traversal via `send_download`
    * Add check for missing Content-Security-Policy
    * Check additional XSS vectors

## v0.6.5

  * Bug Fixes
    * Allow RCE module to be appropriately ignored.

## v0.6.4

  * Enhancements
    * Set timeout for version check.

## v0.6.3

  * Enhancements
    * Add RCE module to check for code execution via `Code` and `EEx`.

  * Deprecations
    * The `--with-code` flag has been changed to `--verbose`. The `--with-code`
    flag will continue to work as expected until v1.0.0, but will print a
    warning message.
