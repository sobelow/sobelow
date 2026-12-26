defmodule Sobelow.Compatibility.Difference do
  @moduledoc false
  @incomplete ~w(unparseable unreadable analysis_error analysis_limit)

  # The frozen scanner always set executionSuccessful even if individual
  # inputs failed. It has no v2 coverage counters. Report what it disclosed.
  def reference_coverage(%{json: json, sarif: %{"runs" => [run]}, exits: exits}) do
    invocations = Map.get(run, "invocations", [])
    diagnostics = notifications(invocations)

    status =
      cond do
        exits.json != exits.sarif or json["total_findings"] != length(run["results"]) ->
          "inconsistent"

        exits.json == 2 or Enum.any?(invocations, &(&1["executionSuccessful"] == false)) or
            Enum.any?(diagnostics, &(&1 in @incomplete)) ->
          "partial"

        true ->
          "reported"
      end

    %{status: status, diagnostics: Enum.frequencies(diagnostics)}
  end

  @doc "Check the candidate's SARIF execution status against the v2 coverage decision."
  @spec consistent_coverage?(map(), map()) :: boolean()
  def consistent_coverage?(run, v2) do
    invocations = run["invocations"]

    if v2["status"] == "complete" do
      v2["policy"]["exit_status"] != 2 and
        Enum.all?(invocations, & &1["executionSuccessful"]) and
        Enum.all?(notifications(invocations), &(&1 not in @incomplete)) and
        Enum.all?(v2["diagnostics"], &(&1["status"] not in @incomplete))
    else
      Enum.all?(invocations, &(&1["executionSuccessful"] == false))
    end
  end

  defp notifications(invocations) do
    for invocation <- invocations,
        item <- Map.get(invocation, "toolExecutionNotifications", []),
        do: get_in(item, ["descriptor", "id"]) || "unknown"
  end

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
    Enum.group_by(first -- second, &elem(&1, 0), &elem(&1, 1))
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
