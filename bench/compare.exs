# Run from the scanner checkout. Never load Mix files from the target.
Code.require_file("difference.exs", __DIR__)

defmodule Sobelow.Benchmark.Compare do
  @moduledoc false
  alias Sobelow.Benchmark.Difference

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
    candidate = Path.expand(opts[:candidate] || Path.join(__DIR__, "../sobelow"))
    reference = if opts[:reference], do: Path.expand(opts[:reference]), else: candidate

    for path <- [candidate, reference],
        not File.regular?(path),
        do: raise("missing executable #{path}")

    results = Enum.map(roots, &project(&1, reference, candidate, opts))

    report = %{
      version: 1,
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

    with {:ok, a} <- reports(reference, old, :reference),
         {:ok, b} <- reports(candidate, new, :candidate),
         {:ok, v2, exit_code} <- capture(candidate, new, :candidate, "json-v2") do
      diff = Difference.compare(a, b, root)
      consistent = exit_code == b.exits.json and v2["policy"]["displayed"] == diff.candidate.count

      Map.merge(diff, %{
        root: Path.relative_to_cwd(root),
        status: if(consistent, do: v2["status"], else: "inconsistent"),
        diagnostics: Enum.frequencies_by(v2["diagnostics"], & &1["status"]),
        coverage: v2["coverage"],
        suppressed: Enum.frequencies_by(v2["suppressed"], & &1["reason"]),
        evidence: Enum.frequencies_by(v2["findings"], & &1["evidence"]["basis"])
      })
    else
      {:error, detail} ->
        %{root: Path.relative_to_cwd(root), status: "unavailable", error: detail}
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

    case Jason.decode(output) do
      {:ok, data} when is_map(data) and code in [0, 1, 2] -> {:ok, data, code}
      _ -> {:error, %{engine: name, format: format, exit_status: code}}
    end
  end
end

System.halt(Sobelow.Benchmark.Compare.run(System.argv()))
