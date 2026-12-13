# Run only from corpus.py. Each project gets a separate VM. Nothing in
# the input directory is on the code path.
Mix.start()
ExUnit.start(autorun: false)

defmodule Corpus do
  import ExUnit.CaptureIO
  alias Sobelow.{FindingLog, Report}
  @probes [Sobelow.XSS.LayoutProbe, Sobelow.Config.FileProbe]
  @only ["XSS.LayoutProbe", "Config.FileProbe"]
  @excluded ~w(config/dev.exs config/test.exs config/dev.secret.exs config/test.secret.exs)

  def run([root, size, revision | pins]) do
    @probes = Sobelow.finding_modules()
    counts = inventory(root, String.to_integer(size))
    pinned = Enum.map(pins, &String.to_integer/1)
    ^pinned = [counts.base, counts.definitions, counts.templates]
    {legacy, old} = cli(root, counts, ["--engine", "legacy"])
    {default, _} = cli(root, counts, [])

    request = [
      root: root,
      only: @only,
      include_scripts: true,
      include_mix_tasks: true,
      router: :none
    ]

    {:ok, fresh} = Sobelow.scan(request ++ [snapshot: true])
    verify(fresh, counts)
    {:ok, replay} = Sobelow.scan(request ++ [snapshot: fresh.snapshot])
    verify(replay, counts)

    if Map.drop(fresh, [:stats, :snapshot]) != Map.drop(replay, [:stats, :snapshot]),
      do: raise("snapshot changed the report")

    if replay.stats[:snapshot_hits] != counts.scanned + 1, do: raise("incomplete reuse")

    {extra, common} = Enum.split_with(fresh.findings, &(&1.vuln_line_no == 0))
    if Enum.sort(Enum.map(extra, & &1.path)) != counts.top, do: raise("script inputs differ")
    if rows(old) != rows(common), do: raise("probe inputs or fingerprints differ")

    if legacy != json(Report.render(%{fresh | findings: common}, "json")),
      do: raise("legacy JSON differs")

    if default != json(Report.render(fresh, "json")), do: raise("default JSON differs")
    if elem(default, 0) != length(fresh.findings), do: raise("renderer dropped observations")

    actual = Enum.sort(for f <- common, do: {f.path, f.vuln_line_no, f.vuln_col_no})

    if counts.sites != actual do
      raise "inventory mismatch: #{length(counts.sites -- actual)} missing, " <>
              "#{length(actual -- counts.sites)} extra"
    end

    IO.puts(
      Enum.join(
        [
          Path.basename(root),
          revision,
          counts.base,
          counts.definitions,
          counts.templates,
          counts.scripts,
          counts.script_definitions,
          length(extra),
          counts.configs,
          counts.ignored,
          counts.hidden,
          counts.scanned
        ],
        "\t"
      )
    )
  end

  defp verify(report, counts) do
    unless report.status == :complete and report.exit_status == 0 and
             report.counts.scanned == counts.scanned and report.counts.ignored == counts.ignored and
             report.counts.discovered == counts.discovered and report.diagnostics == [] and
             report.rules == @probes and report.stats[:checks_run] == length(report.findings) and
             report.suppressed == [] do
      issues = Enum.frequencies_by(report.diagnostics, &{&1.status, &1[:limit]})
      raise "bad coverage #{inspect(report.counts)}, diagnostics #{inspect(issues)}"
    end
  end

  # Enumerate independently of the scanner's glob, metadata and rule paths.
  defp inventory(root, size) do
    paths = paths(root)
    if length(paths) != size, do: raise("file count mismatch")

    files = Enum.map(paths, &Path.relative_to(&1, root)) -- ["mix.exs"]
    {hidden, discovered} = Enum.split_with(files, &String.contains?(&1, "/."))
    {ignored, scanned} = Enum.split_with(discovered, &(&1 in @excluded))
    {configs, code} = Enum.split_with(scanned, &String.starts_with?(&1, "config/"))
    {scripts, base} = Enum.split_with(code, &String.ends_with?(&1, ".exs"))
    {templates, sources} = Enum.split_with(base, &String.ends_with?(&1, "eex"))
    definitions = Enum.flat_map(sources, &definitions(parse(root, &1), &1))
    extra = Enum.map(scripts, &{&1, parse(root, &1)})
    script_definitions = Enum.flat_map(extra, fn {file, ast} -> definitions(ast, file) end)
    singletons = for file <- templates ++ configs, do: {file, 1, 1}

    %{
      discovered: length(discovered),
      scanned: length(scanned),
      hidden: length(hidden),
      ignored: length(ignored),
      base: length(base),
      templates: length(templates),
      definitions: length(definitions),
      configs: length(configs),
      scripts: length(scripts),
      script_definitions: length(script_definitions),
      top: Enum.sort(for {file, ast} <- extra, executable?(ast), do: file),
      sites: Enum.sort(definitions ++ script_definitions ++ singletons)
    }
  end

  defp executable?({:__block__, _, forms}), do: Enum.any?(forms, &executable?/1)

  defp executable?({kind, _, _})
       when kind in [
              :defmodule,
              :defprotocol,
              :defimpl,
              :def,
              :defp,
              :defmacro,
              :defmacrop,
              :quote
            ],
       do: false

  defp executable?(other), do: not is_nil(other)

  defp paths(dir) do
    Enum.flat_map(File.ls!(dir), fn name ->
      path = Path.join(dir, name)
      if File.dir?(path), do: paths(path), else: [path]
    end)
  end

  defp parse(root, file) do
    {:ok, ast} =
      Code.string_to_quoted(File.read!(Path.join(root, file)),
        columns: true,
        emit_warnings: false
      )

    ast
  end

  defp definitions(ast, relative) do
    {_, sites} =
      Macro.prewalk(ast, [], fn
        {kind, loc, [_ | _]} = node, acc when kind in [:def, :defp] ->
          {node, [{relative, loc[:line], loc[:column]} | acc]}

        node, acc ->
          {node, acc}
      end)

    sites
  end

  defp cli(root, counts, engine) do
    args =
      engine ++
        ~w(--format json --no-config --private --summary --no-router
              --include-mix-tasks --include-scripts --only) ++
        [Enum.join(@only, ","), "--root", root]

    {output, stderr} =
      with_io(:stderr, fn ->
        capture_io(fn -> Mix.Tasks.Sobelow.run(args) end)
      end)

    prefix = if engine == [], do: "Scan summary (complete)", else: "Scan summary"

    expected =
      "#{prefix}: discovered: #{counts.discovered}, scanned: #{counts.scanned}, ignored: #{counts.ignored},"

    unless String.contains?(stderr, expected), do: raise("CLI coverage mismatch for #{prefix}")

    findings = for {_, items} <- FindingLog.log(), {_, finding, _} <- items, do: finding
    {json(output), findings}
  end

  defp rows(findings) do
    Enum.sort(
      for f <- findings,
          do:
            {f.rule, f.filename, f.vuln_line_no, f.vuln_col_no, f.vuln_variable, f.fingerprint,
             f.legacy_fingerprint}
    )
  end

  defp json(bytes) do
    %{"findings" => groups, "total_findings" => count} = Jason.decode!(bytes)
    ^count = length(groups["low_confidence"])
    {count, Map.new(groups, fn {grade, rows} -> {grade, Enum.sort(rows)} end)}
  end
end

Corpus.run(System.argv())
