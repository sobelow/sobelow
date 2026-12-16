# Run from the scanner checkout. Never load Mix files from the target.
Code.require_file("difference.exs", __DIR__)

defmodule Sobelow.Compatibility.Compare do
  @moduledoc false
  alias Sobelow.Compatibility.Difference

  @switches [
    reference: :string,
    candidate: :string,
    only: :string,
    no_router: :boolean,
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
    reference = opts[:reference] && Path.expand(opts[:reference])

    if reference && File.regular?(reference) && File.regular?(candidate) &&
         sha(reference) != sha(candidate) do
      compare(roots, reference, candidate, opts)
    else
      IO.puts(:stderr, "Supply an independent --reference escript and a distinct candidate.")
      2
    end
  end

  defp compare(roots, reference, candidate, opts) do
    results = Enum.map(roots, &project(&1, reference, candidate, opts))

    report = %{
      version: 1,
      options: Map.new(Keyword.drop(opts, [:reference, :candidate, :out])),
      reference: "external",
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
    # Complete the candidate run even when the reference fails. A failed
    # command must never be counted as reporting zero findings.
    a = reports(reference, args, :reference)
    b = reports(candidate, args, :candidate)
    summary = Map.put(summary(b), :root, Path.relative_to_cwd(root))

    case {a, b} do
      {{:ok, before}, {:ok, current}} ->
        diff = Difference.compare(before, current, root)
        coverage = Difference.reference_coverage(before)
        status = status(before, current, coverage)

        diff
        |> Map.merge(summary)
        |> Map.put(:status, status)
        |> Map.put(:reference_coverage, coverage)

      _ ->
        errors = for {:error, detail} <- [a, b], do: detail
        Map.merge(summary, %{status: "unavailable", errors: errors})
    end
  end

  defp status(before, current, coverage) do
    cond do
      not consistent?(before) or not consistent?(current) -> "inconsistent"
      before.v2["status"] != "complete" -> before.v2["status"]
      coverage.status != "reported" -> coverage.status
      true -> current.v2["status"]
    end
  end

  defp summary({:error, _}), do: %{}

  defp summary({:ok, %{v2: v2}}) do
    %{
      candidate_status: v2["status"],
      policy: v2["policy"],
      diagnostics: Enum.frequencies_by(v2["diagnostics"], & &1["status"]),
      coverage: v2["coverage"],
      suppressed: Enum.frequencies_by(v2["suppressed"], & &1["reason"]),
      evidence: Enum.frequencies_by(v2["findings"], & &1["evidence"]["basis"])
    }
  end

  defp consistent?(%{v2: v2, exits: %{v2: code}} = current) do
    [run] = current.sarif["runs"]
    expected = Enum.frequencies_by(v2["findings"], &{&1["rule_id"], &1["fingerprints"]["phash2"]})

    actual =
      Enum.frequencies_by(
        run["results"],
        &{&1["ruleId"], &1["partialFingerprints"]["primaryLocationLineHash"]}
      )

    code == current.exits.json and code == current.exits.sarif and
      code == v2["policy"]["exit_status"] and expected == actual and
      v2["policy"]["displayed"] == current.json["total_findings"]
  end

  defp reports(executable, args, name) do
    with {:ok, json, j} <- capture(executable, args, name, "json"),
         {:ok, sarif, s} <- capture(executable, args, name, "sarif"),
         {:ok, v2, code} <- capture(executable, args, name, "json-v2") do
      {:ok, %{json: json, sarif: sarif, v2: v2, exits: %{json: j, sarif: s, v2: code}}}
    end
  end

  defp capture(executable, args, name, format) do
    {output, code} = System.cmd(executable, args ++ ["--format", format])

    with true <- code in [0, 1, 2],
         {:ok, data} <- Jason.decode(output),
         true <- valid?(format, data) do
      {:ok, data, code}
    else
      _ -> {:error, %{engine: name, format: format, exit_status: code}}
    end
  rescue
    ErlangError -> {:error, %{engine: name, format: format, exit_status: "unavailable"}}
  end

  defp valid?("json", %{"findings" => rows, "total_findings" => n}) when is_map(rows) do
    groups = Map.values(rows)

    Enum.all?(groups, fn group ->
      is_list(group) and
        Enum.all?(group, fn
          %{"type" => type, "file" => file} -> is_binary(type) and is_binary(file)
          _ -> false
        end)
    end) and Enum.sum(Enum.map(groups, &length/1)) == n
  end

  defp valid?("sarif", %{"runs" => [%{"results" => rows, "invocations" => [run]}]}) do
    is_list(rows) and is_map(run) and is_boolean(run["executionSuccessful"]) and
      is_list(run["toolExecutionNotifications"]) and
      Enum.all?(run["toolExecutionNotifications"], &match?(%{"descriptor" => %{"id" => _}}, &1)) and
      Enum.all?(
        rows,
        &match?(%{"ruleId" => _, "partialFingerprints" => %{"primaryLocationLineHash" => _}}, &1)
      )
  end

  defp valid?("json-v2", %{
         "schema_version" => 2,
         "status" => status,
         "policy" => %{"exit_status" => code, "displayed" => displayed, "suppressed" => count},
         "findings" => rows,
         "suppressed" => suppressed,
         "diagnostics" => diagnostics,
         "rules" => rules,
         "projects" => projects,
         "coverage" => coverage
       }) do
    status in ~w(complete partial empty failed) and code in [0, 1, 2] and
      is_map(coverage) and is_list(projects) and is_list(rules) and
      is_list(rows) and length(rows) == displayed and Enum.all?(rows, &finding?/1) and
      is_list(suppressed) and length(suppressed) == count and
      Enum.all?(suppressed, &match?(%{"reason" => _}, &1)) and
      is_list(diagnostics) and Enum.all?(diagnostics, &match?(%{"status" => _}, &1))
  end

  defp valid?(_, _), do: false

  defp finding?(%{
         "rule_id" => _,
         "fingerprints" => %{"phash2" => _},
         "evidence" => %{"basis" => _}
       }),
       do: true

  defp finding?(_), do: false
end

System.halt(Sobelow.Compatibility.Compare.run(System.argv()))
