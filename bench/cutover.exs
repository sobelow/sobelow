# Run the actual entry points against disposable copies of the controlled
# all-rules fixture. No target Mix project or dependency version is loaded.
defmodule Sobelow.Benchmark.Cutover do
  @fixture Path.expand("../test/fixtures/apps/all_rules", __DIR__)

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

      scanner = {candidate, root}
      results = sarif(scanner)
      48 = length(results)
      47 = length(Enum.uniq_by(results, & &1["ruleId"]))
      18 = Enum.count(results, &Map.has_key?(&1, "codeFlows"))
      report = scan(scanner, "json-v2", [], 1)

      %{
        "status" => "complete",
        "diagnostics" => [],
        "engine" => "next",
        "policy" => %{"unsuppressed" => 48, "exit_status" => 1}
      } = report

      path = Path.join(root, ".sobelow-skips")

      # In CI, test both historical skip forms with the packaged scanner.
      # With a pinned reference, require exact reports and read each other's files.
      controls =
        for exe <- frozen do
          reference = {exe, root}
          ^results = sarif(reference)
          ^report = scan(reference, "json-v2", [], 1)
          reference
        end

      scanners = [scanner | controls]
      reviews(scanners, root, report)

      saved =
        for source <- scanners do
          mark(source)
          bytes = File.read!(path)
          for target <- scanners, do: skipped(target)
          File.rm!(path)
          bytes
        end

      [_] = Enum.uniq(saved)

      hashes = Enum.map_join(report["findings"], "\n", & &1["fingerprints"]["md5"])
      File.write!(path, hashes)
      for target <- scanners, do: skipped(target)

      IO.puts(
        "Cutover checks passed for 47 rules, 48 occurrences, 18 traces, v2 reviews and both skip formats"
      )
    after
      File.rm_rf!(root)
    end
  end

  # Exercise every rule's review identity in both directions across an upgrade.
  defp reviews(scanners, root, report) do
    path = Path.join(root, "reviews.json")
    flags = ~w(--write-baseline reviews.json --baseline-owner fixture --baseline-reason test)
    ids = Enum.sort(Enum.map(report["findings"], & &1["id"]))
    48 = length(Enum.uniq(ids))

    exports =
      for source <- scanners do
        ^report = scan(source, "json-v2", flags, 1)
        baseline = Jason.decode!(File.read!(path))
        ^ids = Enum.sort(Enum.map(baseline["entries"], & &1["id"]))

        for target <- scanners do
          reviewed = scan(target, "json-v2", ~w(--baseline reviews.json), 0)

          %{"status" => "complete", "findings" => [], "policy" => %{"suppressed" => 48}} =
            reviewed

          ^ids = Enum.sort(reviewed["baseline"]["matched"])
          true = Enum.all?(reviewed["suppressed"], &(&1["reason"] == "baseline"))
        end

        File.rm!(path)
        baseline
      end

    [_] = Enum.uniq(exports)
  end

  defp sarif(scanner) do
    %{"runs" => [run]} = scan(scanner, "sarif", [], 1)
    [%{"executionSuccessful" => true}] = run["invocations"]
    run["results"]
  end

  defp mark(scanner), do: scan(scanner, "json", ["--mark-skip-all"], 1)
  defp skipped(scanner), do: %{"total_findings" => 0} = scan(scanner, "json", ["--skip"], 0)

  defp scan({exe, root}, format, options, expected) do
    flags = ~w(--private --strict --no-config --exit low --root)
    args = flags ++ [root, "--format", format] ++ options
    {output, status} = System.cmd(exe, args)

    if expected != status,
      do: raise("#{exe} #{inspect(args)} exited #{status}, expected #{expected}")

    Jason.decode!(output)
  end
end

Sobelow.Benchmark.Cutover.run(Enum.map(System.argv(), &Path.expand/1))
