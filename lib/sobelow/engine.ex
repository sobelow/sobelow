defmodule Sobelow.Engine do
  @moduledoc false

  alias Sobelow.{Baseline, Evidence, Incremental}
  alias Sobelow.{Finding, FunctionAnalysis, Lexical, Program, Registry, Report, Request, Scan}
  alias Sobelow.Parse.Metadata
  alias Sobelow.Program.Script
  alias Sobelow.{RuleRunner, ScanError, SkipFile, Workspace}
  alias Sobelow.Scan.{Cache, Inputs}

  @doc """
  Validate and run an isolated request with its deadline and optional verification observer.
  """
  @spec scan(Sobelow.Request.t() | keyword(), Sobelow.Scan.Inputs.observer() | nil) ::
          {:ok, Sobelow.Report.t()} | {:error, Sobelow.ScanError.t()}
  def scan(input, observer \\ nil) do
    request = Request.validate!(input)
    run(request, request.timeout_ms, observer)
  rescue
    error in ScanError -> {:error, error}
  end

  defp run(request, :infinity, observer), do: execute(request, observer)
  defp run(_, 0, _), do: timeout(0)

  defp run(request, ms, observer) do
    owner = self()

    task =
      Task.async(fn ->
        result = execute(request, observer)
        # Keep the link while there is work to cancel. Once all workers
        # have finished, a trapping caller needs only the monitored reply.
        Process.unlink(owner)
        result
      end)

    case Task.yield(task, ms) do
      {:ok, result} ->
        result

      nil ->
        Task.shutdown(task, :brutal_kill)
        timeout(ms)
    end
  end

  defp timeout(ms),
    do: {:error, %ScanError{message: "Scan timed out", reason: :timeout_ms, value: ms}}

  @doc "Shut down a caller-owned task and discard even a just-completed scan result."
  @spec cancel(Task.t()) :: {:error, Sobelow.ScanError.t()}
  def cancel(%Task{} = task) do
    Task.shutdown(task, :brutal_kill)
    {:error, %ScanError{message: "Scan cancelled", reason: :cancelled}}
  end

  defp execute(request, observer) do
    selection = Request.select!(request)
    request = Incremental.prepare(request)
    {entries, baseline_sha256} = Baseline.read_with_digest!(request)

    projects =
      Inputs.track(observer, fn ->
        for {options, kind, path} <- Workspace.projects(request) do
          Scan.with_scan(fn ->
            Cache.with_previous(options, fn ->
              analyze(options, kind, path, selection)
            end)
          end)
        end
      end)

    {:ok, Report.build(request, projects, entries, baseline_sha256)}
  rescue
    error in ScanError -> {:error, error}
  end

  defp analyze(request, kind, path, selection) do
    program = Program.prepare(request, kind, selection)
    {external, by_input} = RuleRunner.plan(selection.external, program, kind)
    keys = if request.skip, do: SkipFile.fingerprints(request.root), else: MapSet.new()

    results =
      settings(program) ++
        dependencies(program) ++
        functions(program, Map.get(by_input, :function, [])) ++
        project_findings(program) ++
        templates(program, Map.get(by_input, :template, [])) ++
        RuleRunner.pipelines(Map.get(by_input, :pipeline, []), program.routers, program.root)

    Report.segment(program.app_name, path, results, program.rules, keys, external)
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

  defp functions(%{functions: []}, []), do: []

  defp functions(%{functions: checks, root: root} = program, external) do
    program
    |> Incremental.functions(fn file, templates ->
      Enum.flat_map(file.scan_contexts, fn context ->
        meta =
          file
          |> Map.take([:filename, :file_path, :live_renders, :signatures])
          |> Map.merge(Map.delete(context, :functions))
          |> Map.put(:templates, templates)

        Enum.map(context.functions, fn {definition, lexical} ->
          definition
          |> function(Map.put(meta, :lexical, lexical), root, checks, external)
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

  defp function(definition, meta, root, checks, external) do
    {fun, skips} =
      case definition do
        {fun, annotations} -> {fun, annotations}
        fun -> {fun, []}
      end

    bundled_skips = Enum.map(skips, &Registry.lookup/1)
    scope = Map.get(meta.signatures, Metadata.definition_key(fun))

    Lexical.with_context(meta.lexical, fn ->
      FunctionAnalysis.with_fun(fun, fn ->
        Enum.flat_map(checks, fn check ->
          args = Program.function_arguments(check, fun, meta, root)

          findings =
            invoke(check, args, meta.filename, fn finding ->
              %{finding | scope: scope} |> Evidence.grade(fun, meta) |> Script.original(meta)
            end)

          if check in bundled_skips or Registry.category(check) in bundled_skips,
            do: Enum.map(findings, &%{&1 | suppression: :inline}),
            else: findings
        end) ++ RuleRunner.functions(external, fun, meta, root, scope, skips)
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

  defp templates(%{templates: templates, rules: rules, root: root}, external) do
    checks = Registry.with_input(rules, :render)

    if checks == [] and external == [] do
      []
    else
      templates
      |> Map.values()
      |> Scan.map(fn meta ->
        Enum.flat_map(checks, &invoke(&1, [meta], meta.filename)) ++
          RuleRunner.templates(external, meta, root)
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
