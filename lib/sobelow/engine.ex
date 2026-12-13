defmodule Sobelow.Engine do
  @moduledoc false

  alias Sobelow.Evidence
  alias Sobelow.{Finding, FunctionAnalysis, Lexical, Program, Registry, Report, Request, Scan}
  alias Sobelow.Program.Script
  alias Sobelow.{ScanError, SkipFile}
  alias Sobelow.XSS.Raw

  def scan(input) do
    request = Request.new!(input)
    Scan.with_scan(fn -> run(request) end)
  rescue
    error in ScanError -> {:error, error}
  end

  defp run(request) do
    program = Program.prepare(request)
    keys = if request.skip, do: SkipFile.fingerprints(request.root), else: MapSet.new()

    results =
      settings(program) ++ dependencies(program) ++ functions(program) ++ templates(program)

    {kept, suppressed} = partition(results, keys)
    Scan.finish_discovery()

    {:ok, Report.build(request, kept, suppressed, program.rules, Scan.report(), Scan.stats())}
  end

  defp settings(%{settings: settings}) do
    Enum.flat_map(settings, fn {check, [file | _] = args} -> invoke(check, args, file) end)
  end

  defp dependencies(%{dependencies: checks, root: root}) do
    Enum.flat_map(checks, &invoke(&1, [root], root))
  end

  defp functions(%{functions: []}), do: []

  defp functions(%{files: files, functions: checks, root: root}) do
    files
    |> Scan.map(fn file ->
      Enum.flat_map(file.scan_contexts, fn context ->
        meta =
          file
          |> Map.take([:filename, :file_path, :live_renders])
          |> Map.merge(Map.delete(context, :functions))
          |> Map.put(:templates, &Scan.templates/1)

        Enum.flat_map(context.functions, fn {definition, lexical} ->
          function(definition, Map.put(meta, :lexical, lexical), root, checks)
        end)
      end)
    end)
    |> List.flatten()
  end

  defp function(definition, meta, root, checks) do
    {fun, skips} =
      case definition do
        {fun, annotations} -> {fun, Enum.map(annotations, &Registry.lookup/1)}
        fun -> {fun, []}
      end

    Lexical.with_context(meta.lexical, fn ->
      FunctionAnalysis.with_fun(fun, fn ->
        Enum.flat_map(checks, fn check ->
          args = arguments(check, fun, meta, root)

          findings =
            invoke(check, args, meta.filename, fn finding ->
              finding |> Evidence.grade(fun, meta) |> Script.original(meta)
            end)

          if check in skips or Registry.category(check) in skips,
            do: Enum.map(findings, &%{&1 | suppression: :inline}),
            else: findings
        end)
      end)
    end)
  end

  defp arguments(Raw, fun, meta, root) do
    controller =
      if meta.controller?,
        do: meta.filename |> String.replace_suffix("_controller.ex", "") |> Path.basename()

    [fun, meta, root, controller]
  end

  defp arguments(_, fun, meta, _), do: [fun, meta]

  defp templates(%{templates: templates, rules: rules}) do
    if Raw in rules do
      templates
      |> Map.values()
      |> Scan.map(fn meta ->
        Enum.flat_map(meta.raw, &invoke(Raw, [[&1], meta, nil, nil], meta.filename))
      end)
      |> List.flatten()
    else
      []
    end
  end

  defp invoke(check, args, file, prepare \\ &Function.identity/1) do
    Scan.protect(file, check, [], fn ->
      findings = apply(check, :findings, args)
      Scan.checked()

      Enum.map(findings, fn finding ->
        %{finding | rule: check, evidence: Evidence.basis(check)}
        |> prepare.()
        |> Finding.fetch_fingerprint()
      end)
    end)
  end

  defp partition(findings, keys) do
    Enum.reduce(findings, {[], []}, fn finding, {kept, suppressed} ->
      reason =
        finding.suppression ||
          cond do
            MapSet.member?(keys, finding.fingerprint) -> :fingerprint
            MapSet.member?(keys, finding.legacy_fingerprint) -> :legacy_fingerprint
            true -> nil
          end

      if reason,
        do: {kept, [%{finding: finding, reason: reason} | suppressed]},
        else: {[finding | kept], suppressed}
    end)
  end
end
