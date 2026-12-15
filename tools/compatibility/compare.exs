# Run from the scanner checkout. Never load Mix files from the target.
Code.require_file("difference.exs", __DIR__)

defmodule Sobelow.Compatibility.Compare do
  @moduledoc false
  alias Sobelow.Compatibility.Difference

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
            not consistent?(current, v2, code) -> "inconsistent"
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

  defp consistent?(current, v2, code) do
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
         {:ok, sarif, s} <- capture(executable, args, name, "sarif") do
      {:ok, %{json: json, sarif: sarif, exits: %{json: j, sarif: s}}}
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

  defp valid?("sarif", %{"runs" => [%{"results" => rows}]}), do: is_list(rows)

  defp valid?("json-v2", %{"schema_version" => 2, "policy" => policy, "findings" => rows}),
    do: is_map(policy) and is_list(rows)

  defp valid?(_, _), do: false
end

System.halt(Sobelow.Compatibility.Compare.run(System.argv()))
