defmodule Sobelow.Benchmark.Replay do
  @moduledoc false

  alias Sobelow.{Report, Request}

  # Run before a fixture writes skips, restores a source or changes directory.
  # The candidate VM sees the exact same paths and bytes as the pinned build.
  def compare!(request, reference) do
    expected = contracts(reference)
    # JSON would otherwise turn both the atom :none and the path "none" into
    # the same string. A boolean cannot be a valid router path.
    options = Map.from_struct(request)
    options = if request.router == :none, do: %{options | router: false}, else: options

    args =
      [
        "--erl",
        "+S 2:2",
        "-pa",
        System.fetch_env!("REPLAY_BUILD") <> "/lib/*/ebin",
        "-r",
        System.fetch_env!("REPLAY_HELPER"),
        "-e",
        "Sobelow.Benchmark.Replay.candidate()",
        "--",
        Jason.encode!(options)
      ]

    {output, 0} = System.cmd("elixir", args)
    actual = Jason.decode!(output)

    if actual != expected do
      keys = Enum.uniq(Map.keys(expected) ++ Map.keys(actual))
      fields = for key <- keys, actual[key] != expected[key], do: key
      raise "Contracts changed in #{request.root}: #{inspect(fields)}"
    end

    counts = %{
      reference.status => 1,
      calls: 1,
      findings: length(reference.findings),
      suppressed: length(reference.suppressed),
      traces: Enum.count(reference.findings, &(&1.code_flows != []))
    }

    File.write!(System.fetch_env!("REPLAY_FILE"), Jason.encode!(counts) <> "\n", [:append])
  end

  # The frozen CLI fixture harness uses atom-valued fields for levels, router and limits.
  def candidate do
    beam = :code.which(Sobelow) |> List.to_string() |> Path.expand()

    expected =
      Path.join(System.fetch_env!("REPLAY_BUILD"), "lib/sobelow/ebin/Elixir.Sobelow.beam")

    unless beam == expected, do: raise("unexpected candidate code path")
    [input] = System.argv()
    encoded = Jason.decode!(input)
    fields = Map.keys(Map.from_struct(%Request{}))
    data = Map.new(fields, fn key -> {key, Map.fetch!(encoded, Atom.to_string(key))} end)

    request = %{
      data
      | router: router(data.router),
        threshold: level(data.threshold),
        exit: level(data.exit),
        timeout_ms: limit(data.timeout_ms),
        max_cache_bytes: limit(data.max_cache_bytes)
    }

    {:ok, report} = Sobelow.scan(struct!(Request, request))
    IO.write(Jason.encode!(contracts(report)))
  end

  defp router(false), do: :none
  defp router(path), do: path

  defp limit("infinity"), do: :infinity
  defp limit(value), do: value

  defp level(false), do: false
  defp level("low"), do: :low
  defp level("medium"), do: :medium
  defp level("high"), do: :high

  defp contracts(report) do
    report_fields =
      report
      |> Map.from_struct()
      |> Map.drop([:stats, :snapshot])
      |> Map.new(fn {key, value} -> {Atom.to_string(key), digest(value)} end)

    Enum.reduce(
      ~w(json json-v2 sarif txt compact flycheck quiet github),
      report_fields,
      fn format, acc ->
        text = Report.render(report, format, verbose: true, github_workspace: File.cwd!())
        value = if format in ~w(json json-v2 sarif), do: Jason.decode!(text), else: text
        Map.put(acc, format, digest(value))
      end
    )
  end

  defp digest(term),
    do: :crypto.hash(:sha256, :erlang.term_to_binary(term, [:deterministic])) |> Base.encode16()
end
