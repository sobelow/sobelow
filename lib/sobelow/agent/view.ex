defmodule Sobelow.Agent.View do
  @moduledoc false

  # Select fields explicitly. Never serialize reports, call AST, diagnostic
  # messages, review annotations, trace expressions or digests to a client.
  def scan(entry, args) do
    rows = entry.data.rows |> Map.values() |> Enum.sort_by(&order/1)
    {items, page} = page(rows, args)
    visible = Enum.reject(rows, & &1.suppression)

    %{
      scan: entry.ref,
      coverage: :complete,
      files: entry.data.coverage,
      ci_exit: entry.data.ci_exit,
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
  end

  def arguments(entry, id), do: %{"scan" => entry.ref, "finding" => Map.fetch!(entry.refs, id)}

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

  def changes(diff, left, right, args) do
    changes = Enum.reject(diff.changes, &(&1.kind == :unchanged))
    {items, page} = page(changes, args)

    %{
      from: left.ref,
      to: right.ref,
      coverage: :complete,
      ci_exit: diff.ci_exit.after,
      counts: diff.counts,
      changes: Enum.map(items, &change(&1, left, right))
    }
    |> Map.merge(page)
  end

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
  end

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

  def diagnostics(items) do
    %{
      diagnostic_sites:
        for(item <- Enum.take(items, 5), do: %{code: item.status, location: location(item)}),
      diagnostics_truncated: length(items) > 5
    }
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
