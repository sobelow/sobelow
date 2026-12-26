defmodule Sobelow.Agent.View do
  @moduledoc false

  alias Sobelow.Verification.Result

  # Select fields explicitly. Never serialize reports, call AST, diagnostic
  # messages, review annotations, trace expressions or digests to a client.
  @doc "Summarize a stored scan with a bounded page of findings and coverage information."
  @spec scan(map(), map()) :: map()
  def scan(entry, args) do
    rows = entry.data.rows |> Map.values() |> Enum.sort_by(&order/1)
    {items, page} = page(rows, args)
    visible = Enum.reject(rows, & &1.suppression)

    %{
      scan: entry.ref,
      coverage: :complete,
      files: entry.data.coverage,
      ci_exit: entry.data.ci_exit,
      ci_reason: Result.ci_reason(entry.data.ci_exit),
      unsuppressed: length(visible),
      suppressed: length(rows) - length(visible),
      by_confidence: Enum.frequencies_by(visible, & &1.context["confidence"]),
      reviews: Map.new(entry.data.reviews, fn {state, ids} -> {state, length(ids)} end),
      diagnostics: Enum.frequencies_by(entry.diagnostics, & &1.status),
      findings: Enum.map(items, &finding(&1, entry))
    }
    |> Map.merge(page)
    |> Map.merge(diagnostics(entry.diagnostics))
  end

  defp order(row) do
    site = row.location
    {site.file, site.line, site.column, row.rule_id, row.argument, row.id}
  end

  defp finding(row, entry) do
    %{
      ref: entry.refs[row.id],
      rule_id: row.rule_id,
      argument: row.argument,
      confidence: row.context["confidence"],
      basis: row.context["basis"],
      location: location(row.location),
      suppression: row.suppression,
      review: row.review
    }
    |> rule_arguments(entry)
  end

  @spec rule_arguments(map(), map()) :: map()
  defp rule_arguments(result, entry) do
    case get_in(entry, [:rules, result.rule_id, :ref]) do
      nil -> result
      ref -> Map.put(result, :rule_arguments, %{"rule" => ref})
    end
  end

  @doc "Map a local occurrence ID to the tool references for one scan."
  @spec arguments(map(), String.t()) :: map()
  def arguments(entry, id), do: %{"scan" => entry.ref, "finding" => Map.fetch!(entry.refs, id)}

  @doc "Show a finding and a page of its evidence locations without exposing trace expressions."
  @spec explain(map(), map(), map()) :: map()
  def explain(entry, row, args) do
    steps =
      for {path, i} <- Enum.with_index(row.paths, 1),
          {site, j} <- Enum.with_index(path, 1),
          do: {i, j, site}

    {items, page} = page(steps, args)
    finding = finding(row, entry)

    %{
      scan: entry.ref,
      finding: finding,
      verify_arguments: arguments(entry, row.id),
      paths: length(row.paths),
      steps: for({i, j, site} <- items, do: %{path: i, step: j, location: location(site)}),
      limitation: limitation(row)
    }
    |> Map.merge(page)
  end

  defp limitation(%{context: %{"basis" => "ambiguous_owner"}}),
    do: "Several callees are possible. Confirm the selected module and argument."

  defp limitation(%{paths: []}),
    do: "No path was observed. Check callers and dynamic dispatch before drawing a conclusion."

  defp limitation(_),
    do: "A possible path was observed. Confirm routing, branch conditions and other callers."

  @doc "Page through changed occurrences and include the comparison counts and scan references."
  @spec changes(map(), map(), map(), map()) :: map()
  def changes(diff, left, right, args) do
    changes = Enum.reject(diff.changes, &(&1.kind == :unchanged))
    {items, page} = page(changes, args)

    %{
      from: left.ref,
      to: right.ref,
      coverage: :complete,
      ci_exit: diff.ci_exit.after,
      ci_reason: Result.ci_reason(diff.ci_exit.after),
      counts: diff.counts,
      changes: Enum.map(items, &change(&1, left, right))
    }
    |> Map.merge(page)
  end

  @doc "Describe one changed occurrence, preferring the current scan for follow-up."
  @spec change(map(), map(), map()) :: map()
  def change(row, left, right) do
    # Investigate the edited occurrence unless only the earlier one remains.
    focus = if row.after, do: right, else: left

    %{
      kind: row.kind,
      reasons: row.reasons,
      rule_id: row.rule_id,
      argument: row.argument,
      explain_arguments: arguments(focus, row.id),
      before: side(row.before, left.refs[row.id]),
      after: side(row.after, right.refs[row.id])
    }
    |> rule_arguments(focus)
    |> path_note(row)
  end

  defp path_note(result, %{first_changed_step: step}) do
    Map.merge(result, %{
      first_changed_step: step,
      note:
        "Path content changed. Matching locations can hide a different input. Inspect the caller edit locally. Source expressions are omitted."
    })
  end

  defp path_note(result, _), do: result

  defp side(nil, _), do: nil

  defp side(row, ref) do
    %{
      ref: ref,
      location: location(row.location),
      confidence: row.confidence,
      basis: row.basis,
      suppression: row.suppression,
      review: row.review
    }
  end

  @doc "Limit diagnostic sites and prioritize conditions that prevent complete coverage."
  @spec diagnostics([map()]) :: map()
  def diagnostics(items) do
    {blocking, other} =
      Enum.split_with(
        items,
        &(&1.status in [:analysis_limit, :analysis_error, :unreadable, :unparseable])
      )

    %{
      diagnostic_sites: for(item <- Enum.take(blocking ++ other, 5), do: diagnostic(item)),
      diagnostics_truncated: length(items) > 5
    }
  end

  defp diagnostic(item) do
    details = Map.take(item, [:rule_id, :reason, :limit, :value, :attempted])
    Map.merge(%{code: item.status, location: location(item)}, details)
  end

  defp location(%{file: file} = site) do
    path =
      if is_binary(file) and Path.type(file) == :relative and ".." not in Path.split(file),
        do: URI.encode(file, &(&1 == ?/ or URI.char_unreserved?(&1)))

    if is_binary(path) and byte_size(path) > 512,
      do: %{file: nil, truncated: true, line: site.line, column: site.column},
      else: %{file: path, line: site.line, column: site.column}
  end

  defp page(rows, args) do
    offset = Map.get(args, "offset", 0)
    limit = Map.get(args, "limit", 10)
    total = length(rows)
    next = if offset + limit < total, do: offset + limit

    {Enum.slice(rows, offset, limit),
     %{offset: offset, total: total, next_offset: next, truncated: offset > 0 or not is_nil(next)}}
  end
end
