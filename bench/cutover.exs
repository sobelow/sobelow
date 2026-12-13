# Run the actual entry points against disposable copies of the controlled
# all-rules fixture. No target Mix project or dependency version is loaded.
defmodule Sobelow.Benchmark.Cutover do
  @fixture Path.expand("../test/fixtures/apps/all_rules", __DIR__)
  @headers "SBLW007"

  def run([candidate | frozen]) do
    root =
      Path.join(
        System.tmp_dir!(),
        "sobelow-contract-" <> Base.encode16(:crypto.strong_rand_bytes(12))
      )

    File.mkdir!(root)

    try do
      File.cp_r!(@fixture, root)
      # A literal analyzer input. Never fetch these dependencies.
      File.write!(Path.join(root, "mix.lock"), """
      %{
        plug: {:hex, :plug, "1.3.1"},
        phoenix: {:hex, :phoenix, "1.2.0"},
        coherence: {:hex, :coherence, "0.5.1"},
        ecto: {:hex, :ecto, "2.2.0"}
      }
      """)

      next = {candidate, root, []}
      legacy = {candidate, root, ~w(--engine legacy)}
      results = sarif(next)
      old = sarif(legacy)
      48 = length(results)
      47 = length(Enum.uniq_by(results, & &1["ruleId"]))
      true = contract(results) == contract(old)
      5 = Enum.count(old, &Map.has_key?(&1, "codeFlows"))
      18 = Enum.count(results, &Map.has_key?(&1, "codeFlows"))
      [] = traces(old) -- traces(results)

      report = scan(next, "json-v2", [], 1)

      %{
        "status" => "complete",
        "diagnostics" => [],
        "engine" => "next",
        "policy" => %{"unsuppressed" => 48, "exit_status" => 1}
      } = report

      path = Path.join(root, ".sobelow-skips")

      if frozen != [] do
        [reference] = frozen
        historical({reference, root, []}, next, path, results)
      end

      # Verify compatibility in both directions, including old bare MD5s.
      mark(legacy)
      saved = File.read!(path)
      skipped(next)
      File.rm!(path)
      mark(next)
      ^saved = File.read!(path)
      skipped(legacy)

      hashes = Enum.map_join(report["findings"], "\n", & &1["fingerprints"]["md5"])
      File.write!(path, hashes)
      skipped(next)
      skipped(legacy)
      for reference <- frozen, do: skipped({reference, root, []})

      IO.puts(
        "Cutover checks passed for 47 rules, 48 occurrences, 18 traces and both skip formats"
      )
    after
      File.rm_rf!(root)
    end
  end

  defp historical(reference, next, path, results) do
    original = sarif(reference)
    47 = length(original)
    [] = contract(original) -- contract(results)
    [added] = contract(results) -- contract(original)
    %{"ruleId" => @headers, "locations" => [location]} = added

    %{"artifactLocation" => %{"uri" => "lib/router.ex"}, "region" => %{"startLine" => 4}} =
      location["physicalLocation"]

    [] = traces(original) -- traces(results)
    13 = length(traces(results) -- traces(original))

    mark(reference)
    skipped(reference)

    %{"total_findings" => 1, "findings" => %{"high_confidence" => [item]}} =
      scan(next, "json", ["--skip"], 1)

    "Config.Headers:" <> _ = item["type"]
    File.rm!(path)
  end

  defp contract(results), do: results |> Enum.map(&Map.delete(&1, "codeFlows")) |> Enum.sort()
  defp traces(results), do: Enum.filter(results, &Map.has_key?(&1, "codeFlows"))

  defp sarif(engine) do
    %{"runs" => [run]} = scan(engine, "sarif", [], 1)
    [%{"executionSuccessful" => true}] = run["invocations"]
    run["results"]
  end

  defp mark(engine), do: scan(engine, "json", ["--mark-skip-all"], 1)
  defp skipped(engine), do: %{"total_findings" => 0} = scan(engine, "json", ["--skip"], 0)

  defp scan({exe, root, engine}, format, options, expected) do
    flags = ~w(--private --strict --no-config --exit low --root)
    args = engine ++ flags ++ [root, "--format", format] ++ options
    {output, status} = System.cmd(exe, args)

    if expected != status,
      do: raise("#{exe} #{inspect(args)} exited #{status}, expected #{expected}")

    Jason.decode!(output)
  end
end

Sobelow.Benchmark.Cutover.run(Enum.map(System.argv(), &Path.expand/1))
