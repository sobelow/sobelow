# Run from the scanner checkout. Never load Mix files from the target.
Code.require_file("difference.exs", __DIR__)

defmodule Sobelow.Compatibility.Compare do
  @moduledoc false
  alias Sobelow.Compatibility.Difference

  @levels ~w(low medium high)
  @groups Enum.map(@levels, &(&1 <> "_confidence"))
  @file_states ~w(scanned ignored unreadable unparseable pending unselected)
  @switches [
    reference: :string,
    candidate: :string,
    only: :string,
    skip: :boolean,
    include_scripts: :boolean,
    include_mix_tasks: :boolean,
    threshold: :string,
    exit: :string,
    strict: :boolean,
    fail_on_change: :boolean,
    out: :string
  ]

  def run(argv) do
    {opts, roots} = OptionParser.parse!(argv, strict: @switches)
    if roots == [], do: raise("supply one or more project roots as positional arguments")
    candidate = Path.expand(opts[:candidate] || Path.join(__DIR__, "../../sobelow"))
    reference = if opts[:reference], do: Path.expand(opts[:reference]), else: candidate

    for path <- [candidate, reference],
        not File.regular?(path),
        do: raise("missing executable #{path}")

    results = Enum.map(roots, &project(&1, reference, candidate, opts))

    report = %{
      version: 1,
      options: Map.new(Keyword.drop(opts, [:reference, :candidate, :out])),
      reference: if(opts[:reference], do: "external", else: "branch-legacy"),
      reference_sha256: sha(reference),
      candidate_sha256: sha(candidate),
      projects: results
    }

    bytes = Jason.encode!(report, pretty: true)
    if opts[:out], do: File.write!(opts[:out], bytes <> "\n"), else: IO.puts(bytes)

    cond do
      Enum.any?(results, &(&1.status != "complete")) -> 2
      opts[:fail_on_change] && Enum.any?(results, & &1.changed) -> 1
      true -> 0
    end
  end

  defp sha(path), do: :crypto.hash(:sha256, File.read!(path)) |> Base.encode16(case: :lower)

  defp project(root, reference, candidate, opts) do
    root = Path.expand(root)
    flags = Keyword.drop(opts, [:reference, :candidate, :out, :fail_on_change])
    args = ["--private", "--no-config", "--root", root] ++ OptionParser.to_argv(flags)
    old = if opts[:reference], do: args, else: ["--engine", "legacy" | args]
    new = ["--engine", "next" | args]

    # Finish the candidate even if the frozen engine fails before emitting
    # a report. Never interpret a missing report as zero findings.
    a = reports(reference, old, :reference)
    b = reports(candidate, new, :candidate)
    structured = capture(candidate, new, :candidate, "json-v2")
    summary = Map.put(summary(structured), :root, Path.relative_to_cwd(root))

    case {a, b, structured} do
      {{:ok, before}, {:ok, current}, {:ok, v2, code}} ->
        diff = Difference.compare(before, current, root)
        coverage = Difference.reference_coverage(before)

        status =
          cond do
            not consistent?(current, v2, code, diff.candidate) -> "inconsistent"
            coverage.status != "reported" -> coverage.status
            true -> v2["status"]
          end

        diff
        |> Map.merge(summary)
        |> Map.put(:status, status)
        |> Map.put(:reference_coverage, coverage)

      _ ->
        errors = for {:error, detail} <- [a, b, structured], do: detail
        Map.merge(summary, %{status: "unavailable", errors: errors})
    end
  end

  defp summary({:error, _}), do: %{}

  defp summary({:ok, v2, _}) do
    %{
      candidate_status: v2["status"],
      policy: v2["policy"],
      diagnostics: Enum.frequencies_by(v2["diagnostics"], & &1["status"]),
      coverage: v2["coverage"],
      suppressed: Enum.frequencies_by(v2["suppressed"], & &1["reason"]),
      evidence: Enum.frequencies_by(v2["findings"], & &1["evidence"]["basis"])
    }
  end

  defp consistent?(current, v2, code, totals) do
    [run] = current.sarif["runs"]
    expected = Enum.frequencies_by(v2["findings"], &{&1["rule_id"], &1["fingerprints"]["phash2"]})

    actual =
      Enum.frequencies_by(
        run["results"],
        &{&1["ruleId"], &1["partialFingerprints"]["primaryLocationLineHash"]}
      )

    code == current.exits.json and code == current.exits.sarif and
      code == v2["policy"]["exit_status"] and expected == actual and
      Difference.consistent_coverage?(run, v2) and consistent_policy?(v2, totals)
  end

  defp consistent_policy?(v2, totals) do
    policy = v2["policy"]
    counts = policy["by_confidence"]
    visible = selected(counts, policy["threshold"])

    policy["suppressed"] == length(v2["suppressed"]) and
      policy["unsuppressed"] == Enum.sum(Map.values(counts)) and
      policy["displayed"] == totals.count and visible == totals.by_confidence and
      visible == Enum.frequencies_by(v2["findings"], & &1["confidence"]) and
      policy["exit_status"] == decision(policy, v2["status"])
  end

  # Display and exit thresholds apply independently to all unsuppressed findings.
  defp selected(_counts, false), do: %{}

  defp selected(counts, threshold) do
    levels = Enum.drop_while(@levels, &(&1 != threshold))
    for {level, n} <- counts, n > 0, level in levels, into: %{}, do: {level, n}
  end

  defp decision(policy, status) do
    cond do
      status in ~w(empty failed) or (status == "partial" and policy["strict"]) -> 2
      selected(policy["by_confidence"], policy["exit"]) != %{} -> 1
      true -> 0
    end
  end

  defp reports(executable, args, name) do
    with {:ok, json, j} <- capture(executable, args, name, "json"),
         {:ok, sarif, s} <- capture(executable, args, name, "sarif") do
      {:ok, %{json: json, sarif: sarif, exits: %{json: j, sarif: s}}}
    end
  end

  defp capture(executable, args, name, format) do
    {output, code} = System.cmd(executable, args ++ ["--format", format])

    with true <- code in [0, 1, 2],
         {:ok, data} <- Jason.decode(output),
         true <- valid?(format, data, name) do
      {:ok, data, code}
    else
      _ -> {:error, %{engine: name, format: format, exit_status: code}}
    end
  end

  defp valid?("json", %{"findings" => rows, "total_findings" => n}, engine) when is_map(rows) do
    valid_row? = fn row ->
      text?(row["type"]) and text?(row["file"]) and
        (engine == :reference or count?(row["line"]))
    end

    Enum.all?(rows, fn {name, group} ->
      (engine == :reference or name in @groups) and objects?(group, valid_row?)
    end) and Enum.sum(Enum.map(Map.values(rows), &length/1)) === n
  end

  defp valid?("sarif", %{"runs" => [%{"results" => rows} = run]}, engine) do
    invocations = Map.get(run, "invocations", [])

    (engine == :reference or invocations != []) and
      objects?(invocations, &invocation?(&1, engine)) and objects?(rows, &result?(&1, engine))
  end

  defp valid?(
         "json-v2",
         %{
           "schema_version" => 2,
           "status" => status,
           "coverage" => counts,
           "policy" => policy
         } = report,
         _
       ) do
    status in ~w(complete partial empty failed) and policy?(policy) and coverage?(counts, status) and
      objects?(report["diagnostics"], &text?(&1["status"])) and
      objects?(report["suppressed"], &text?(&1["reason"])) and
      objects?(report["findings"], &finding?/1)
  end

  defp valid?(_, _, _), do: false

  defp objects?(rows, valid? \\ fn _ -> true end) do
    is_list(rows) and Enum.all?(rows, &(is_map(&1) and valid?.(&1)))
  end

  defp text?(value), do: is_binary(value) and value != ""
  defp count?(n), do: is_integer(n) and n >= 0

  defp policy?(policy) do
    is_map(policy) and policy["exit_status"] in [0, 1, 2] and
      policy["threshold"] in @levels and policy["exit"] in [false | @levels] and
      is_boolean(policy["strict"]) and
      Enum.all?(~w(displayed suppressed unsuppressed), &count?(policy[&1])) and
      is_map(policy["by_confidence"]) and
      Enum.all?(policy["by_confidence"], fn {level, n} -> level in @levels and count?(n) end)
  end

  defp coverage?(counts, status) do
    is_map(counts) and Enum.all?(@file_states, &count?(counts[&1])) and
      Enum.sum(Enum.map(@file_states, &counts[&1])) === counts["discovered"] and
      (status != "complete" or
         (counts["scanned"] > 0 and
            Enum.all?(~w(unreadable unparseable pending), &(counts[&1] == 0))))
  end

  defp finding?(%{
         "rule_id" => id,
         "confidence" => level,
         "location" => %{"file" => file, "line" => line, "column" => column},
         "fingerprints" => %{"phash2" => hash},
         "evidence" => %{"basis" => basis}
       }) do
    text?(id) and text?(hash) and text?(basis) and level in @levels and
      text?(file) and count?(line) and count?(column)
  end

  defp finding?(_), do: false

  defp invocation?(row, engine) do
    success = Map.get(row, "executionSuccessful", if(engine == :reference, do: true))
    notifications = Map.get(row, "toolExecutionNotifications", [])

    is_boolean(success) and objects?(notifications, &notification?(&1, engine))
  end

  defp notification?(%{"descriptor" => %{"id" => id}}, _), do: text?(id)
  defp notification?(item, :reference), do: is_map(Map.get(item, "descriptor", %{}))
  defp notification?(_, _), do: false

  defp result?(%{"ruleId" => id} = row, engine) do
    hashes = Map.get(row, "partialFingerprints", %{})
    locations = Map.get(row, "locations", [])
    flows = Map.get(row, "codeFlows", [])

    is_map(hashes) and Enum.all?(Map.values(hashes), &is_binary/1) and
      case engine do
        :reference ->
          (is_binary(id) or is_nil(id)) and objects?(locations) and objects?(flows)

        :candidate ->
          text?(id) and text?(hashes["primaryLocationLineHash"]) and locations != [] and
            objects?(locations, &location?/1) and objects?(flows, &flow?/1)
      end
  end

  defp result?(_, _), do: false

  defp location?(%{
         "physicalLocation" => %{"artifactLocation" => %{"uri" => uri}, "region" => region}
       }) do
    text?(uri) and is_map(region) and
      Enum.all?(~w(startLine startColumn endLine endColumn), fn key ->
        is_integer(region[key]) and region[key] > 0
      end)
  end

  defp location?(_), do: false

  defp flow?(flow) do
    flow["threadFlows"] != [] and
      objects?(flow["threadFlows"], fn thread ->
        thread["locations"] != [] and objects?(thread["locations"], &location?(&1["location"]))
      end)
  end
end

System.halt(Sobelow.Compatibility.Compare.run(System.argv()))
