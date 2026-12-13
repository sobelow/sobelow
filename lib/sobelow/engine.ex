defmodule Sobelow.Engine do
  @moduledoc false

  alias Sobelow.{Baseline, Evidence}
  alias Sobelow.{Finding, FunctionAnalysis, Lexical, Program, Registry, Report, Request, Scan}
  alias Sobelow.Parse.Metadata
  alias Sobelow.Program.Script
  alias Sobelow.{ScanError, SkipFile, Workspace}

  def scan(input) do
    {request, selection} = Request.prepare!(input)
    entries = Baseline.read!(request)

    projects =
      for {options, kind, path} <- Workspace.projects(request) do
        Scan.with_scan(fn ->
          Sobelow.Snapshot.with_previous(options, fn ->
            analyze(options, kind, path, selection)
          end)
        end)
      end

    {:ok, Report.build(request, projects, entries)}
  rescue
    error in ScanError -> {:error, error}
  end

  defp analyze(request, kind, path, selection) do
    program = Program.prepare(request, kind, selection)
    keys = if request.skip, do: SkipFile.fingerprints(request.root), else: MapSet.new()

    results =
      settings(program) ++
        dependencies(program) ++
        functions(program) ++ project_findings(program) ++ templates(program)

    Report.segment(program.app_name, path, results, program.rules, keys)
  rescue
    error in ScanError ->
      if kind == :single, do: reraise(error, __STACKTRACE__)

      child_error(Path.join(request.root, "mix.exs"))
      Report.segment(nil, path, [], [], MapSet.new())
  end

  defp child_error(file) do
    case Scan.source(file) do
      {:error, reason} ->
        Scan.discover([file], fn _ -> false end)
        Scan.record(file, :unreadable, "Could not read #{file}: #{:file.format_error(reason)}")

      {:ok, _} ->
        Scan.warn("Could not determine the child application in #{file}", :analysis_error, file)
    end
  end

  defp settings(%{settings: settings}) do
    Enum.flat_map(settings, fn
      {check, [directory, configs]} ->
        Enum.flat_map(configs, fn name ->
          invoke(check, [directory, [name]], Path.join(directory, name))
        end)

      {check, [file | _] = args} ->
        invoke(check, args, file)
    end)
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
          |> Map.take([:filename, :file_path, :live_renders, :signatures])
          |> Map.merge(Map.delete(context, :functions))
          |> Map.put(:templates, &Scan.templates/1)

        Enum.map(context.functions, fn {definition, lexical} ->
          definition
          |> function(Map.put(meta, :lexical, lexical), root, checks)
          |> bundle()
        end)
      end)
    end)
    |> Enum.flat_map(fn groups -> Enum.flat_map(groups, &unbundle/1) end)
  end

  # Sending a message between BEAM processes copies each occurrence of an
  # AST. Share the function source once across all results of a definition.
  defp bundle([%{fun_source: source}, _ | _] = results) when not is_nil(source) do
    rows =
      Enum.map(results, fn
        %{fun_source: ^source} = row -> %{row | fun_source: :shared_definition}
        row -> row
      end)

    {source, rows}
  end

  defp bundle(results), do: results

  defp unbundle({source, rows}) do
    Enum.map(rows, fn
      %{fun_source: :shared_definition} = row -> %{row | fun_source: source}
      row -> row
    end)
  end

  defp unbundle(results), do: results

  defp function(definition, meta, root, checks) do
    {fun, skips} =
      case definition do
        {fun, annotations} -> {fun, Enum.map(annotations, &Registry.lookup/1)}
        fun -> {fun, []}
      end

    scope = Map.get(meta.signatures, Metadata.definition_key(fun))

    Lexical.with_context(meta.lexical, fn ->
      FunctionAnalysis.with_fun(fun, fn ->
        Enum.flat_map(checks, fn check ->
          args = Program.function_arguments(check, fun, meta, root)

          findings =
            invoke(check, args, meta.filename, fn finding ->
              %{finding | scope: scope} |> Evidence.grade(fun, meta) |> Script.original(meta)
            end)

          if check in skips or Registry.category(check) in skips,
            do: Enum.map(findings, &%{&1 | suppression: :inline}),
            else: findings
        end)
      end)
    end)
  end

  defp project_findings(%{files: files, rules: rules, root: root}) do
    # A supplemental pass cannot turn an empty set of definitions into
    # a successful scan.
    checks = Registry.with_input(rules, :project)

    if checks != [] and Enum.any?(files, &definitions?/1) do
      Enum.flat_map(checks, fn check ->
        collect(check, root, fn -> check.project_findings(files) end, &Function.identity/1)
      end)
    else
      []
    end
  end

  defp definitions?(file), do: Enum.any?(file.scan_contexts, &(&1.functions != []))

  defp templates(%{templates: templates, rules: rules}) do
    case Registry.with_input(rules, :render) do
      [] ->
        []

      checks ->
        templates
        |> Map.values()
        |> Scan.map(fn meta ->
          Enum.flat_map(checks, &invoke(&1, [meta], meta.filename))
        end)
        |> List.flatten()
    end
  end

  defp invoke(check, args, file, prepare \\ &Function.identity/1) do
    collect(check, file, fn -> apply(check, :findings, args) end, prepare)
  end

  defp collect(check, file, run, prepare) do
    Scan.protect(file, check, [], fn ->
      findings = run.()
      Scan.checked()

      Enum.map(findings, fn finding ->
        %{finding | rule: check, evidence: finding.evidence || Evidence.basis(check)}
        |> prepare.()
        |> Finding.fetch_fingerprint()
      end)
    end)
  end
end
