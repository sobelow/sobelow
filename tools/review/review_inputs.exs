# Standalone v2 consumer. Work only from the three exported documents.
unless Code.ensure_loaded?(Sobelow.Comparison.Delta) do
  Code.require_file("../../lib/sobelow/comparison/delta.ex", __DIR__)
end

defmodule Sobelow.Tools.ReviewInputs do
  @moduledoc false

  @states ~w(matched changed expired stale unexamined)
  @levels ~w(low medium high)
  @bases ~w(ambiguous_owner configuration dependency_version event_path literal_argument
            parameter request_path rule template_assignment template_expression unresolved)

  def states, do: @states

  @doc "Hash the exact review bytes used by a scan."
  @spec baseline_digest(binary()) :: String.t()
  def baseline_digest(bytes), do: :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)

  def compare(baseline, base, head) do
    %{"version" => 2, "entries" => entries} = Jason.decode!(baseline)
    trusted = index!(entries)
    digest = baseline_digest(baseline)

    before = snapshot!(base, trusted, digest)
    current = snapshot!(head, trusted, digest)
    check!(before.version == current.version, "Scanner versions differ.")
    check!(before.rules == current.rules, "Active rule sets differ.")
    check!(before.projects == current.projects, "Project selections differ.")
    check!(base["inputs"] == head["inputs"], "Source selections differ.")
    check!(before.policy == current.policy, "CI settings differ.")

    {:ok, changes(before.rows, current.rows)}
  rescue
    # Never forward decoder errors, paths from exceptions or inspected terms.
    _ -> {:error, "Expected a trusted v2 baseline and two well-formed JSON v2 reports."}
  catch
    {:invalid, reason} -> {:error, reason}
  end

  defp snapshot!(report, trusted, digest) do
    check!(
      report["schema_version"] === 2 and report["engine"] == "next",
      "Both reports must use the next engine and JSON v2."
    )

    check!(report["status"] == "complete", "Both scans must have complete coverage.")
    check!(report["baseline"]["unexamined"] == [], "Some reviews were unexamined.")

    inputs = report["inputs"]
    check!(is_map(inputs), "Missing input metadata. Regenerate both reports with the same build.")
    check!(inputs["baseline_sha256"] == digest, "Both scans must use the same trusted baseline.")

    check!(
      inputs["skip"] == false and inputs["file_exclusions"] === 0,
      "Rerun both scans without skips or file exclusions."
    )

    check!(
      Enum.all?(~w(include_scripts include_mix_tasks workspace), &is_boolean(inputs[&1])) and
        (inputs["router"] in ["auto", "none"] or digest?(inputs["router"])),
      "Invalid source selection."
    )

    version = report["sobelow_version"]
    rules = report["rules"]

    check!(is_binary(version) and version != "", "Missing scanner version.")

    check!(
      is_list(rules) and rules != [] and Enum.all?(rules, &rule?/1) and Enum.uniq(rules) == rules,
      "Invalid active rule set."
    )

    %{
      version: version,
      projects: coverage!(report),
      policy: policy!(report),
      rules: Enum.sort(rules),
      rows: rows!(report, trusted)
    }
  end

  @counts ~w(scanned ignored unselected pending unreadable unparseable discovered)
  defp coverage!(%{
         "coverage" => counts,
         "projects" => [_ | _] = projects,
         "diagnostics" => diagnostics,
         "inputs" => inputs
       })
       when is_list(diagnostics) do
    ready = Enum.all?(projects, &ready?(&1, inputs["workspace"]))

    totals =
      Enum.all?(@counts, fn key ->
        Enum.sum(Enum.map(projects, & &1["counts"][key])) === counts[key]
      end)

    warnings = Enum.all?(diagnostics, &(&1["status"] in ~w(warning missing_router)))

    check!(
      ready and totals and warnings and counts["scanned"] > 0,
      "Coverage is incomplete or inconsistent."
    )

    check!(Enum.uniq_by(projects, & &1["path"]) == projects, "Duplicate projects.")
    Enum.sort(Enum.map(projects, &{&1["path"], &1["app"]}))
  end

  # A workspace's shared root can legitimately have no applicable checks.
  defp ready?(%{"path" => ".", "app" => nil, "status" => status, "counts" => counts}, true),
    do: status in ~w(complete empty) and complete?(counts)

  defp ready?(%{"path" => path, "app" => app, "status" => "complete", "counts" => counts}, _) do
    is_binary(path) and is_binary(app) and complete?(counts) and counts["scanned"] > 0
  end

  defp ready?(_, _), do: false

  # With explicit exclusions disabled, the scanner can still ignore dev/test
  # config and discover files outside the selected rules. Account for both.
  defp complete?(counts) do
    Enum.all?(@counts, &(is_integer(counts[&1]) and counts[&1] >= 0)) and
      counts["scanned"] + counts["ignored"] + counts["unselected"] == counts["discovered"] and
      Enum.all?(~w(unreadable unparseable pending), &(counts[&1] == 0))
  end

  defp policy!(%{"policy" => policy, "findings" => visible, "suppressed" => hidden}) do
    check!(
      policy["threshold"] == "low" and policy["displayed"] === length(visible) and
        policy["unsuppressed"] === length(visible) and policy["suppressed"] === length(hidden) and
        policy["by_confidence"] === Enum.frequencies_by(visible, & &1["confidence"]),
      "Reports must be unfiltered with consistent policy totals."
    )

    check!(
      policy["exit"] in [false | @levels] and is_boolean(policy["strict"]) and
        policy["exit_status"] in [0, 1],
      "Invalid CI policy or decision."
    )

    Map.take(policy, ~w(exit strict))
  end

  defp index!(rows) do
    by_id = Map.new(rows, &{Map.fetch!(&1, "id"), &1})

    check!(
      length(rows) == map_size(by_id) and Enum.all?(Map.keys(by_id), &id?/1),
      "Invalid or duplicate semantic IDs."
    )

    by_id
  end

  defp rows!(report, trusted) do
    visible = report["findings"]
    hidden = report["suppressed"]

    check!(
      Enum.all?(hidden, &(&1["reason"] == "baseline")) and
        Enum.all?(visible, &(not Map.has_key?(&1, "reason"))),
      "Unexpected suppression."
    )

    rows = index!(visible ++ hidden)
    reviews = reviews!(report["baseline"], trusted, rows)
    rules = MapSet.new(report["rules"])

    Map.new(rows, fn {id, row} ->
      {state, entry} = Map.get(reviews, id, {"unreviewed", nil})
      check!(MapSet.member?(rules, row["rule_id"]), "A finding is outside the active rule set.")
      location = location!(row["location"])
      {context, paths, argument} = evidence!(row, state, entry)

      {id,
       %{
         id: id,
         rule: row["rule_id"],
         location: location,
         state: state,
         context: context,
         paths: paths,
         argument: argument
       }}
    end)
  end

  # Review groups contain historical IDs. Only the scanner can resolve old
  # inline event IDs, and finding identity across revisions uses current IDs.
  defp reviews!(groups, entries, rows) do
    aliases = Map.get(groups, "aliases", %{})
    check!(Enum.all?(@states, &is_list(groups[&1])), "Missing review states.")
    ids = for state <- @states, id <- groups[state], do: {id, state}

    check!(
      Enum.sort(Enum.map(ids, &elem(&1, 0))) == Enum.sort(Map.keys(entries)),
      "The reports must account for every trusted review exactly once."
    )

    valid =
      Enum.all?(aliases, fn {old, current} ->
        get_in(entries, [old, "evidence", "basis"]) == "event_path" and
          not Map.has_key?(rows, old) and Map.has_key?(rows, current) and
          not Map.has_key?(entries, current)
      end)

    check!(is_map(aliases) and valid, "Invalid review aliases.")

    reviews =
      Map.new(ids, fn {id, state} ->
        entry = entries[id]
        current = Map.get(aliases, id, id)
        row = rows[current]

        check!(consistent?(state, entry, row), "Review states and findings disagree.")
        {current, {state, entry}}
      end)

    check!(map_size(reviews) == length(ids), "Multiple reviews refer to the same finding.")
    reviews
  end

  defp consistent?(state, _entry, nil), do: state in ["stale", "expired"]

  defp consistent?(state, entry, row) do
    state != "stale" and entry["rule_id"] == row["rule_id"] and
      entry["file"] == row["location"]["file"]
  end

  # A matched suppression omits the trace. Its evidence must be the context
  # recorded in the trusted baseline. For all visible rows use that revision's
  # evidence, even if the review was already out of date at the base.
  defp evidence!(%{"reason" => "baseline"} = row, "matched", entry) do
    check!(row["review"] == Map.take(entry, ~w(owner reason expires)), "Review metadata differs.")
    {context!(entry["evidence"]), nil, nil}
  end

  defp evidence!(row, state, entry) do
    check!(
      state != "matched" and not Map.has_key?(row, "reason"),
      "Review and suppression disagree."
    )

    %{"paths" => paths, "argument" => argument} = evidence = row["evidence"]

    check!(
      is_nil(argument) or (is_integer(argument) and argument >= 0),
      "Invalid argument index."
    )

    context = context!(Map.put(evidence, "confidence", row["confidence"]))
    check!(state != "changed" or context != entry["evidence"], "Reopened evidence is unchanged.")

    check!(
      is_list(paths) and Enum.empty?(paths) == is_nil(context["path_digest"]),
      "Missing or inconsistent evidence paths."
    )

    {context, Enum.map(paths, &path!/1), argument}
  end

  defp path!([_ | _] = path) do
    Enum.map(path, &location!/1)
  end

  defp context!(
         %{"confidence" => confidence, "basis" => basis, "path_digest" => digest} = context
       )
       when confidence in @levels and basis in @bases do
    check!(
      digest?(digest) or (is_nil(digest) and basis not in ~w(request_path event_path)),
      "Missing or inconsistent path digest."
    )

    Map.take(context, ~w(confidence basis path_digest))
  end

  defp location!(%{"file" => file, "line" => line, "column" => column})
       when is_integer(line) and line >= 0 and is_integer(column) and column >= 0 do
    check!(relative?(file), "Expected project-relative locations.")
    {file, line, column}
  end

  def relative?(file) do
    is_binary(file) and file != "" and Path.type(file) == :relative and
      ".." not in Path.split(file) and not Regex.match?(~r/\A(?:[a-zA-Z]:|\\)/, file)
  end

  defp changes(before, current) do
    groups =
      current
      |> Map.values()
      |> Enum.sort_by(&{&1.location, &1.rule, &1.argument, &1.id})
      |> Enum.map(&{before[&1.id], &1})
      |> Enum.group_by(&change/1)

    absent = Enum.count(before, fn {id, _} -> not Map.has_key?(current, id) end)
    Map.put(groups, :absent, absent)
  end

  defp change({nil, _}), do: :new

  defp change({left, right}) do
    check!(
      left.rule == right.rule and elem(left.location, 0) == elem(right.location, 0) and
        (is_nil(left.paths) or is_nil(right.paths) or left.argument == right.argument),
      "The same ID refers to different findings."
    )

    cond do
      Sobelow.Comparison.Delta.evidence(left.context, right.context) != [] -> :evidence
      left.state != right.state -> :review
      true -> :unchanged
    end
  end

  defp check!(true, _), do: :ok
  defp check!(_, reason), do: throw({:invalid, reason})

  defp id?(id), do: is_binary(id) and Regex.match?(~r/\Av2:[0-9a-f]{64}\z/, id)

  defp rule?(id),
    do:
      is_binary(id) and
        Regex.match?(~r/\A(?:SBLW[0-9]{3,}|[A-Z][A-Za-z0-9]*\/[a-z0-9]+(?:-[a-z0-9]+)*)\z/, id)

  defp digest?(id), do: is_binary(id) and Regex.match?(~r/\A[0-9a-f]{64}\z/, id)
end
