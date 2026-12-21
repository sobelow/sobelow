defmodule Sobelow.Comparison do
  @moduledoc false

  alias Sobelow.Comparison.Delta
  alias Sobelow.{Finding, Identity, Report}

  @version Mix.Project.config()[:version]
  @states [:matched, :changed, :expired, :stale, :unexamined]
  @kinds [:new, :unchanged, :changed, :newly_suppressed, :no_longer_reported]

  # This metadata stays on library reports. JSON v2 has its own stable
  # contract and deliberately omits evidence on suppressed rows.
  @doc """
  Record project selection and result counts so later comparisons can reject filtered reports.
  """
  @spec metadata(Sobelow.Request.t(), [map()], [Sobelow.Finding.t()], [map()]) :: map()
  def metadata(request, segments, visible, hidden) do
    exclusions =
      request.ignore_files
      |> Enum.map(&Path.relative_to(Path.expand(&1, request.root), Path.expand(request.root)))
      |> Enum.sort()

    selection = {Enum.sort(request.only), Enum.sort(request.ignore), exclusions}

    projects =
      for segment <- segments do
        builtins = Enum.map(segment.rules, & &1.id())
        external = Enum.map(segment.external, & &1.id)
        {segment.project.path, segment.project.app, Enum.sort(builtins ++ external)}
      end

    %{
      version: @version,
      selection: :crypto.hash(:sha256, :erlang.term_to_binary(selection)),
      projects: Enum.sort(projects),
      findings: length(visible),
      suppressed: length(hidden)
    }
  end

  @doc "Validate both reports and compare the visible and suppressed occurrences together."
  @spec compare(Sobelow.Report.t(), Sobelow.Report.t()) :: {:ok, map()} | {:error, atom()}
  def compare(left, right) do
    with {:ok, before} <- prepare(left),
         {:ok, current} <- prepare(right) do
      diff(before, current)
    end
  end

  # Reduce a private report to exactly the data needed for comparisons.
  # A long-lived host can release AST, caches and review annotations now.
  @doc "Validate a report and retain only the data needed for comparison."
  @spec prepare(Sobelow.Report.t()) :: {:ok, map()} | {:error, atom()}
  def prepare(%Report{} = report) do
    with :ok <- validate(report) do
      reviews = states(report.baseline)
      root = Identity.prefixes(report.root)
      visible = Enum.map(report.findings, &row(&1, nil, reviews, root))

      hidden =
        Enum.map(report.suppressed, fn entry ->
          row(entry.finding, entry.reason, reviews, root)
        end)

      rows = Map.new(visible ++ hidden, &{&1.id, &1})

      if map_size(rows) == length(visible) + length(hidden) do
        {:ok,
         %{
           scope: scope(report),
           rows: rows,
           reviews: Map.take(report.baseline, @states),
           coverage: report.counts,
           ci_exit: report.exit_status
         }}
      else
        {:error, :duplicate_id}
      end
    end
  rescue
    _ -> {:error, :invalid_report}
  end

  def prepare(_), do: {:error, :missing_report}

  defp scope(report) do
    %{
      version: report.comparison.version,
      projects: report.comparison.projects,
      rules: Enum.sort(report.rule_ids),
      selection: report.comparison.selection,
      inputs: report.inputs,
      policy: {report.strict, report.exit}
    }
  end

  defp validate(report) do
    cond do
      report.status != :complete -> {:error, :incomplete_coverage}
      report.threshold != :low -> {:error, :filtered_report}
      report.baseline.unexamined != [] -> {:error, :unexamined_reviews}
      report.comparison.findings != length(report.findings) -> {:error, :filtered_report}
      report.comparison.suppressed != length(report.suppressed) -> {:error, :filtered_report}
      not covered?(report) -> {:error, :incomplete_coverage}
      true -> :ok
    end
  end

  defp covered?(report) do
    counts = report.counts

    report.exit_status in [0, 1] and report.rule_ids != [] and
      counts.scanned > 0 and counts.pending + counts.unreadable + counts.unparseable == 0 and
      counts.scanned + counts.ignored + counts.unselected == counts.discovered and
      Enum.all?(report.diagnostics, &(&1.status in [:warning, :missing_router])) and
      Enum.all?(report.projects, &ready?(&1, report.inputs.workspace)) and
      Enum.all?(counts, fn {key, n} ->
        Enum.sum(Enum.map(report.projects, & &1.counts[key])) == n
      end)
  end

  defp ready?(%{path: ".", app: nil, status: :empty}, true), do: true
  defp ready?(project, _), do: project.status == :complete and project.counts.scanned > 0

  defp states(baseline) do
    aliases = Map.get(baseline, :aliases, %{})

    for state <- @states, id <- Map.fetch!(baseline, state), into: %{} do
      {Map.get(aliases, id, id), state}
    end
  end

  defp row(finding, suppression, reviews, root) do
    id = finding.semantic_id
    {context, paths} = Identity.review_evidence(finding, root)

    %{
      id: id,
      rule_id: Finding.rule_id(finding),
      argument: finding.argument,
      location: site(finding.path, finding.vuln_line_no, finding.vuln_col_no),
      context: context,
      step_keys: step_keys(paths),
      paths: Enum.map(finding.code_flows, &path(&1, root)),
      suppression: suppression,
      review: Map.get(reviews, id, :unreviewed)
    }
  end

  # The same file and line may now pass a different field. Keep private
  # equality keys for the steps, never the source-derived trace messages.
  defp step_keys(paths) do
    for {path, i} <- Enum.with_index(paths, 1), {step, j} <- Enum.with_index(path, 1) do
      {i, j, :crypto.hash(:sha256, :erlang.term_to_binary(step, minor_version: 1))}
    end
  end

  defp path(steps, root) do
    for {file, line, column, _} <- steps, do: site(Identity.relative(file, root), line, column)
  end

  defp site(file, line, column) do
    if Path.type(file) != :relative or ".." in Path.split(file), do: raise(ArgumentError)
    %{file: file, line: line, column: column}
  end

  @doc "Compare prepared reports with matching scopes and sort changes by source location."
  @spec diff(map(), map()) :: {:ok, map()} | {:error, :incompatible_reports}
  def diff(%{scope: same} = left, %{scope: same} = right) do
    ids = Enum.uniq(Map.keys(left.rows) ++ Map.keys(right.rows))

    changes =
      ids
      |> Enum.map(&Delta.compare(left.rows[&1], right.rows[&1]))
      |> Enum.sort_by(fn item ->
        site = (item.after || item.before).location
        {site.file, site.line, site.column, item.rule_id, item.argument, item.id}
      end)

    counts = Enum.frequencies_by(changes, & &1.kind)

    {:ok,
     %{
       schema_version: 1,
       counts: Map.new(@kinds, &{&1, Map.get(counts, &1, 0)}),
       changes: changes,
       reviews: %{before: left.reviews, after: right.reviews},
       ci_exit: %{before: left.ci_exit, after: right.ci_exit},
       coverage: %{before: left.coverage, after: right.coverage}
     }}
  end

  def diff(_, _), do: {:error, :incompatible_reports}
end
