defmodule Sobelow.Report do
  @moduledoc """
  One completed scan. `findings` contains all unsuppressed results, including
  results hidden by the display threshold. `suppressed` preserves the findings
  and their suppression reason for audit. Neither collection depends on a renderer.
  `rules` lists the selected rule modules and `rule_ids` lists their stable IDs.

  `status` describes input coverage (`:complete`, `:partial`, `:empty` or `:failed`).
  `exit_status` is a decision, never a call to halt the VM. 0 means pass, 1 means
  findings met the exit threshold and 2 means the scan could not satisfy policy.

  `snapshot` and `incremental` are optional caller-owned caches. Renderers
  omit both. Only complete reports can carry a `Sobelow.Incremental` cache.
  `stats` distinguishes successful checks (`:checks_run`), failed invocations
  (`:checks_failed`) and checks reused after validation (`:checks_reused`).
  """

  alias Sobelow.{Baseline, Comparison, Identity, Scan}
  alias Sobelow.Parse.UncheckedTerms.Limits
  alias Sobelow.Scan.Cache

  defstruct [
    :root,
    :status,
    :exit_status,
    :threshold,
    :exit,
    :strict,
    :counts,
    :stats,
    :snapshot,
    :incremental,
    :rules,
    :baseline,
    :inputs,
    :comparison,
    rule_ids: [],
    custom_rule_descriptors: [],
    projects: [],
    findings: [],
    suppressed: [],
    diagnostics: []
  ]

  @typedoc "Coverage of the selected checks and their inputs."
  @type status :: :complete | :partial | :empty | :failed

  @typedoc "A completed scan, including results below the display threshold."
  @type t :: %__MODULE__{
          root: Path.t(),
          status: status(),
          exit_status: 0 | 1 | 2,
          threshold: Sobelow.Request.level(),
          exit: false | Sobelow.Request.level(),
          strict: boolean(),
          counts: %{optional(atom()) => non_neg_integer()},
          stats: %{optional(atom()) => non_neg_integer()},
          snapshot: Sobelow.Snapshot.t() | nil,
          incremental: Sobelow.Incremental.t() | nil,
          rules: [module()],
          baseline: map(),
          inputs: map(),
          comparison: map(),
          rule_ids: [String.t()],
          custom_rule_descriptors: [map()],
          projects: [map()],
          findings: [Sobelow.Finding.t()],
          suppressed: [
            %{
              finding: Sobelow.Finding.t(),
              reason: :baseline | :inline | :fingerprint | :legacy_fingerprint,
              review: map() | nil
            }
          ],
          diagnostics: [map()]
        }

  @doc """
  Render the same completed report multiple ways without repeating analysis.
  Returns a string, or `nil` when a format has nothing to display. Options are
  `:verbose` for text and `:github_workspace` for GitHub annotation paths.
  """
  @spec render(t(), String.t()) :: String.t() | nil
  @spec render(t(), String.t(), keyword()) :: String.t() | nil
  defdelegate render(report, format, options \\ []), to: Sobelow.Render

  @doc """
  Compare two complete, unfiltered library reports. Includes suppressed
  occurrences. The result is versioned and JSON-encodable. No source, review
  notes or trace messages are included. File locations remain local data.

  Returns `{:ok, comparison}` or `{:error, reason}`. Compatible checkouts
  may have different absolute roots. See `Sobelow.Verification` to bind
  a task to one working tree and evaluate a regression policy.
  """
  @spec compare(t(), t()) :: {:ok, map()} | {:error, atom()}
  defdelegate compare(before, current), to: Comparison

  @doc "Findings selected for display, in deterministic file order."
  @spec visible(t()) :: [Sobelow.Finding.t()]
  def visible(%__MODULE__{} = report) do
    Enum.filter(report.findings, &meets?(&1.confidence, report.threshold))
  end

  @doc false
  @spec segment(String.t() | nil, Path.t(), [Sobelow.Finding.t()], [module()], MapSet.t(), [
          Sobelow.RulePack.Registry.rule()
        ]) :: map()
  def segment(app, path, results, rules, keys, external \\ []) do
    Scan.finish_discovery()
    coverage = Scan.report()
    stats = Scan.stats()

    %{
      project: %{app: app, path: path, status: status(coverage, stats), counts: coverage.counts},
      artifacts: Cache.finish(),
      results: Enum.map(results, &mark_skip(&1, keys)),
      diagnostics: coverage.diagnostics,
      rules: rules,
      external: external,
      stats: stats
    }
  end

  defp mark_skip(finding, keys) do
    cond do
      finding.suppression ->
        finding

      MapSet.member?(keys, finding.fingerprint) ->
        %{finding | suppression: :fingerprint}

      MapSet.member?(keys, finding.legacy_fingerprint) ->
        %{finding | suppression: :legacy_fingerprint}

      true ->
        finding
    end
  end

  @doc false
  @spec build(Sobelow.Request.t(), [map()], [map()], String.t() | nil) :: t()
  def build(request, segments, entries, baseline_sha256 \\ nil) do
    projects = Enum.map(segments, & &1.project)
    rules = segments |> Enum.flat_map(& &1.rules) |> Enum.uniq()
    external = segments |> Enum.flat_map(& &1.external) |> Enum.uniq()
    rule_ids = Enum.map(rules, & &1.id()) ++ Enum.map(external, & &1.id)
    stats = sum(segments, :stats)
    diagnostics = Enum.flat_map(segments, & &1.diagnostics)
    counts = sum(projects, :counts)
    status = status(%{counts: counts, diagnostics: diagnostics}, stats)
    results = segments |> Enum.flat_map(& &1.results) |> Identity.assign(request.root)
    {matched, baseline} = Baseline.match(entries, results, request, rule_ids, status)
    {findings, suppressed} = partition(results, matched)

    %__MODULE__{
      root: request.root,
      baseline: baseline,
      comparison: Comparison.metadata(request, segments, findings, suppressed),
      inputs:
        Limits.inputs(request, %{
          baseline_sha256: baseline_sha256,
          include_scripts: request.include_scripts,
          include_mix_tasks: request.include_mix_tasks,
          workspace: request.workspace,
          skip: request.skip,
          file_exclusions: length(request.ignore_files),
          router: router_input(request.router, request.root)
        }),
      snapshot: Sobelow.Snapshot.collect(request, segments),
      rules: rules ++ Enum.map(external, & &1.module),
      rule_ids: rule_ids,
      custom_rule_descriptors: Enum.map(external, &Sobelow.RulePack.Registry.descriptor/1),
      threshold: request.threshold,
      strict: request.strict,
      exit: request.exit,
      findings: Enum.sort_by(findings, &order/1),
      suppressed: Enum.sort_by(suppressed, &order(&1.finding)),
      projects: projects,
      diagnostics: diagnostics,
      counts: counts,
      stats: stats,
      status: status,
      exit_status: decision(request, findings, status)
    }
    |> Sobelow.Incremental.collect(request, segments)
  end

  # Compare explicit selections across checkouts without exporting custom paths.
  defp router_input(nil, _), do: :auto
  defp router_input(:none, _), do: :none

  defp router_input(path, root) do
    relative = path |> Path.expand(root) |> Path.relative_to(Path.expand(root))
    :crypto.hash(:sha256, relative) |> Base.encode16(case: :lower)
  end

  defp sum(items, key) do
    Enum.reduce(items, %{}, fn item, acc ->
      Map.merge(acc, Map.fetch!(item, key), fn _, a, b -> a + b end)
    end)
  end

  defp partition(findings, matched) do
    Enum.reduce(findings, {[], []}, fn finding, {kept, suppressed} ->
      review = Map.get(matched, finding.semantic_id)

      reason =
        if review && finding.suppression != :inline, do: :baseline, else: finding.suppression

      if reason,
        do: {kept, [%{finding: finding, reason: reason, review: review} | suppressed]},
        else: {[finding | kept], suppressed}
    end)
  end

  defp order(finding) do
    {finding.filename, finding.vuln_line_no, finding.vuln_col_no, finding.type, finding.argument,
     finding.vuln_variable, finding.attributes, finding.fingerprint}
  end

  defp status(coverage, stats) do
    incomplete =
      Enum.any?(
        coverage.diagnostics,
        &(&1.status in [:unparseable, :unreadable, :analysis_error, :analysis_limit])
      )

    checks = Map.get(stats, :checks_run, 0) + Map.get(stats, :checks_reused, 0)
    failures = Map.get(stats, :checks_failed, 0)

    cond do
      checks == 0 and failures > 0 -> :failed
      incomplete and coverage.counts.scanned == 0 -> :failed
      incomplete -> :partial
      checks == 0 or coverage.counts.scanned == 0 -> :empty
      true -> :complete
    end
  end

  defp decision(request, findings, status) do
    cond do
      status in [:empty, :failed] -> 2
      request.strict and status == :partial -> 2
      request.exit && Enum.any?(findings, &meets?(&1.confidence, request.exit)) -> 1
      true -> 0
    end
  end

  defp meets?(:high, _), do: true
  defp meets?(_, :low), do: true
  defp meets?(confidence, threshold), do: confidence == threshold
end
