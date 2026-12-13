defmodule Sobelow.Benchmark.Difference do
  @moduledoc false

  # Compare multisets, including duplicate calls with identical legacy
  # fingerprints. Never write source, variable names or trace messages.
  def compare(old, new, root) do
    before = rows(old.json, root)
    after_rows = rows(new.json, root)
    changes = changes(before, after_rows)
    sarif = compare_sarif(old.sarif, new.sarif)
    exits = %{reference: old.exits, candidate: new.exits}

    %{
      changed: changes != [] or old.exits != new.exits or sarif.changed,
      reference: totals(before),
      candidate: totals(after_rows),
      changes: changes,
      sarif: sarif,
      exits: exits
    }
  end

  defp rows(%{"findings" => findings, "total_findings" => count}, root) do
    rows =
      for {level, entries} <- findings, entry <- entries do
        rule = entry |> Map.fetch!("type") |> String.split(":", parts: 2) |> hd()
        file = Sobelow.Identity.relative(Map.fetch!(entry, "file"), root)
        fields = Map.drop(entry, ["file", "line"])

        location = %{
          line: entry["line"],
          confidence: String.replace_suffix(level, "_confidence", "")
        }

        {{rule, file, fields}, location}
      end

    if length(rows) != count, do: raise("inconsistent finding count")
    rows
  end

  defp totals(rows) do
    %{
      count: length(rows),
      by_rule: Enum.frequencies_by(rows, fn {{rule, _, _}, _} -> rule end),
      by_confidence: Enum.frequencies_by(rows, fn {_, location} -> location.confidence end)
    }
  end

  defp changes(before, after_rows) do
    left = unmatched(before, after_rows)
    right = unmatched(after_rows, before)

    for {rule, file, _fields} = key <- Enum.uniq(Map.keys(left) ++ Map.keys(right)),
        change <- pair(Map.get(left, key, []), Map.get(right, key, [])) do
      Map.merge(change, %{rule: rule, file: file})
    end
    |> Enum.sort()
  end

  defp unmatched(first, second) do
    counts = Enum.frequencies(second)

    first
    |> Enum.frequencies()
    |> Enum.flat_map(fn {item, n} ->
      List.duplicate(item, max(n - Map.get(counts, item, 0), 0))
    end)
    |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
  end

  # Pair changed confidence at the same line first. Surface a possible move
  # only when one unmatched occurrence remains on each side.
  defp pair(left, right) do
    before = Enum.group_by(left, & &1.line)
    after_rows = Enum.group_by(right, & &1.line)
    lines = Enum.uniq(Map.keys(before) ++ Map.keys(after_rows))

    {changes, removed, added} =
      Enum.reduce(lines, {[], [], []}, fn line, {changed, lost, gained} ->
        old = Map.get(before, line, []) |> Enum.sort()
        new = Map.get(after_rows, line, []) |> Enum.sort()
        pairs = for {a, b} <- Enum.zip(old, new), do: %{change: :confidence, before: a, after: b}
        n = length(pairs)
        {pairs ++ changed, Enum.drop(old, n) ++ lost, Enum.drop(new, n) ++ gained}
      end)

    case {removed, added} do
      {[a], [b]} ->
        [%{change: :possible_move, before: a, after: b} | changes]

      _ ->
        changes ++
          Enum.map(removed, &%{change: :removed, before: &1}) ++
          Enum.map(added, &%{change: :added, after: &1})
    end
  end

  defp compare_sarif(%{"runs" => [old]}, %{"runs" => [new]}) do
    before = Map.fetch!(old, "results")
    after_rows = Map.fetch!(new, "results")
    locations = delta(before, after_rows, &location/1)
    fingerprints = delta(before, after_rows, &{&1["ruleId"], &1["partialFingerprints"]})
    traces = fn rows -> Enum.filter(rows, &(&1["codeFlows"] not in [nil, []])) end
    paths = delta(traces.(before), traces.(after_rows), &{location(&1), &1["codeFlows"]})
    changed = Enum.frequencies(before) != Enum.frequencies(after_rows)

    %{changed: changed, locations: locations, fingerprints: fingerprints, traces: paths}
  end

  defp location(result), do: {result["ruleId"], result["locations"]}

  defp delta(before, after_rows, key) do
    left = Enum.frequencies_by(before, key)
    right = Enum.frequencies_by(after_rows, key)
    kept = Enum.reduce(left, 0, fn {k, n}, acc -> min(n, Map.get(right, k, 0)) + acc end)
    %{added: length(after_rows) - kept, removed: length(before) - kept, retained: kept}
  end
end
