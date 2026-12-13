# Run only from corpus.py. Each project gets a separate VM and only a
# source inventory probe. Nothing in the input directory is on the code path.
Mix.start()
ExUnit.start(autorun: false)

defmodule Corpus do
  import ExUnit.CaptureIO
  alias Sobelow.{FindingLog, Report}
  alias Sobelow.XSS.LayoutProbe

  def run([root, size, revision, definitions, templates]) do
    [LayoutProbe] = Sobelow.finding_modules()
    name = Path.basename(root)
    count = String.to_integer(size)
    expected = inventory(root, count)
    {legacy, output} = legacy(root, count)
    request = [root: root, only: ["XSS.LayoutProbe"], include_mix_tasks: true, router: :none]
    {:ok, fresh} = Sobelow.scan(request ++ [snapshot: true])
    verify(fresh, count)
    {:ok, replay} = Sobelow.scan(request ++ [snapshot: fresh.snapshot])
    verify(replay, count)

    if Map.drop(fresh, [:stats, :snapshot]) != Map.drop(replay, [:stats, :snapshot]),
      do: raise("snapshot changed the report")

    if replay.stats[:snapshot_hits] != count + 1, do: raise("incomplete reuse")
    expected_count = String.to_integer(definitions) + String.to_integer(templates)
    {^expected_count, _} = rendered = json(output)
    if rendered != json(Report.render(fresh, "json")), do: raise("JSON rows differ")
    if rows(legacy) != rows(fresh.findings), do: raise("probe inputs or fingerprints differ")

    actual =
      Enum.sort(for f <- fresh.findings, do: {f.path, f.vuln_line_no, f.vuln_col_no})

    if expected != actual do
      raise "inventory mismatch: #{length(expected -- actual)} missing, " <>
              "#{length(actual -- expected)} extra"
    end

    template_count = Enum.count(actual, fn {path, _, _} -> String.ends_with?(path, "eex") end)

    unless template_count == String.to_integer(templates) and length(actual) == expected_count,
      do: raise("pinned counts changed for #{name}")

    IO.puts(Enum.join([name, revision, count, definitions, templates], "\t"))
  end

  defp verify(report, count) do
    unless report.status == :complete and report.exit_status == 0 and
             report.counts.scanned == count and report.counts.discovered == count and
             report.diagnostics == [] and report.rules == [LayoutProbe] and
             report.stats[:checks_run] == length(report.findings) and report.suppressed == [] do
      issues = Enum.frequencies_by(report.diagnostics, &{&1.status, &1[:limit]})
      raise "bad coverage #{inspect(report.counts)}, diagnostics #{inspect(issues)}"
    end
  end

  # Enumerate independently of the scanner's glob, metadata and rule paths.
  defp inventory(root, count) do
    files = paths(root)
    if length(files) != count + 1, do: raise("file count mismatch")

    files
    |> Enum.flat_map(fn path ->
      relative = Path.relative_to(path, root)

      cond do
        relative == "mix.exs" -> []
        String.ends_with?(path, "eex") -> [{relative, 1, 1}]
        true -> definitions(path, relative)
      end
    end)
    |> Enum.sort()
  end

  defp paths(dir) do
    Enum.flat_map(File.ls!(dir), fn name ->
      path = Path.join(dir, name)
      if File.dir?(path), do: paths(path), else: [path]
    end)
  end

  defp definitions(path, relative) do
    {:ok, ast} = Code.string_to_quoted(File.read!(path), columns: true, emit_warnings: false)

    {_, sites} =
      Macro.prewalk(ast, [], fn
        {kind, loc, [_ | _]} = node, acc when kind in [:def, :defp] ->
          {node, [{relative, loc[:line], loc[:column]} | acc]}

        node, acc ->
          {node, acc}
      end)

    sites
  end

  defp legacy(root, count) do
    args = ~w(--engine legacy --format json --no-config --private --summary --no-router
              --include-mix-tasks --only XSS.LayoutProbe --root) ++ [root]

    {output, stderr} =
      with_io(:stderr, fn ->
        capture_io(fn -> Mix.Tasks.Sobelow.run(args) end)
      end)

    unless String.contains?(stderr, "Scan summary: discovered: #{count}, scanned: #{count},"),
      do:
        raise(
          "legacy coverage mismatch: #{inspect(Regex.run(~r/Scan summary:.+/, stderr))} for #{count}"
        )

    findings = for {_, items} <- FindingLog.log(), {_, finding, _} <- items, do: finding
    {findings, output}
  end

  defp rows(findings) do
    Enum.sort(
      for f <- findings,
          do: {
            f.filename,
            f.vuln_line_no,
            f.vuln_col_no,
            f.vuln_variable,
            f.fingerprint,
            f.legacy_fingerprint
          }
    )
  end

  defp json(bytes) do
    %{"findings" => groups, "total_findings" => count} = Jason.decode!(bytes)
    ^count = length(groups["low_confidence"])
    {count, Map.new(groups, fn {grade, rows} -> {grade, Enum.sort(rows)} end)}
  end
end

Corpus.run(System.argv())
