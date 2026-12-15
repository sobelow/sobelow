defmodule Sobelow.Benchmark.Incremental do
  @moduledoc false

  alias Sobelow.{Engine, Registry, Scan, Snapshot}
  alias Sobelow.Scan.Packed

  # One immutable generation owned by the caller. Keep this separate from the
  # public snapshot, which can only contain file-local preparation artifacts.
  defstruct snapshot: true, projects: %{}

  def scan(options, previous \\ nil, limits \\ []) do
    {budget, timeout} = limits!(limits)
    run = fn -> analyze(options, current(previous), budget) end

    case timeout do
      :infinity -> run.()
      ms -> await(Task.async(run), ms)
    end
  end

  defp limits!(limits) do
    unless Keyword.keyword?(limits) and
             Keyword.keys(limits) -- [:max_cache_bytes, :timeout_ms] == [] do
      raise ArgumentError, "Expected unique cache and timeout limits"
    end

    budget = Keyword.get(limits, :max_cache_bytes, :infinity)
    timeout = Keyword.get(limits, :timeout_ms, :infinity)

    unless budget == :infinity or (is_integer(budget) and budget >= 0),
      do: raise(ArgumentError, "Invalid max_cache_bytes")

    unless timeout == :infinity or timeout in 0..4_294_967_295,
      do: raise(ArgumentError, "Invalid timeout_ms")

    {budget, timeout}
  end

  defp current(%__MODULE__{snapshot: %Snapshot{} = snapshot} = previous) do
    if snapshot.version == %Snapshot{}.version, do: previous, else: %__MODULE__{}
  end

  defp current(_), do: %__MODULE__{}

  defp await(task, ms) do
    case Task.yield(task, ms) do
      {:ok, result} -> result
      nil -> cancel(task, :timeout_ms, ms)
    end
  end

  def cancel(task), do: cancel(task, :cancelled, nil)

  defp cancel(task, reason, value) do
    # Even if completion raced the caller, never publish a discarded result.
    Task.shutdown(task, :brutal_kill)
    {:error, %{status: :failed, exit_status: 2, reason: reason, value: value}}
  end

  defp analyze(options, previous, budget) do
    options = [snapshot: previous.snapshot] ++ options
    ref = make_ref()

    try do
      result =
        if Keyword.get(options, :rule_packs, []) == [] do
          Engine.scan(options, &schedule(&1, &2, previous.projects, ref))
        else
          # A pack can consult arbitrary external state.
          Sobelow.scan(options)
        end

      with {:ok, report} <- result do
        finish(report, Process.get(ref, %{}), budget)
      end
    after
      Process.delete(ref)
    end
  end

  defp finish(%{status: :complete} = report, projects, budget) do
    next = %__MODULE__{snapshot: report.snapshot, projects: projects}
    bytes = :erlang.external_size(next)

    if budget != :infinity and bytes > budget do
      result(report, nil, 0, 1)
    else
      result(report, next, bytes, 0)
    end
  end

  defp finish(report, _, _), do: result(report, nil, 0, 0)

  defp result(report, next, bytes, evictions) do
    stats = Map.merge(report.stats, %{cache_bytes: bytes, evictions: evictions})
    {:ok, %{report | snapshot: nil, stats: stats}, next}
  end

  defp schedule(program, run, previous, ref) do
    if reliable?() do
      key = project_key(program)
      prior = Map.get(previous, key, %{})
      plan = Enum.map(program.files, &lookup(&1, prior))
      changed = for {:run, file, _} <- plan, do: file
      Scan.increment(:files_checked, length(changed))

      # Keep discovery order even when every other file is a cache hit.
      checks = length(program.functions)

      {groups, {[], rows}} =
        Enum.map_reduce(plan, {Scan.map(changed, run), %{}}, &collect(&1, &2, checks))

      Process.put(ref, Map.put(Process.get(ref, %{}), key, rows))
      groups
    else
      Scan.increment(:fallbacks)
      Scan.increment(:files_checked, length(program.files))
      Scan.map(program.files, run)
    end
  end

  defp reliable? do
    Enum.all?(Scan.report().diagnostics, &(&1.status in [:missing_router, :invalid_directive]))
  end

  defp project_key(program) do
    # A newly added higher-priority template can change a previous miss.
    # Treat the whole template index as a dependency for render-aware checks.
    templates =
      if Registry.with_input(program.functions, :render) != [], do: hash(program.templates)

    hash(
      {program.root, Path.expand(program.root), program.app_name, Scan.env(:skip),
       program.functions, templates}
    )
  end

  defp lookup(file, prior) do
    # Depend on the full, freshly linked input to the checks. This includes
    # negative evidence (lost paths, fixed arguments, URL-only observations)
    # and intermediate helpers even when no finding mentions the helper.
    path = hash(file.file_path)
    source = Snapshot.digest(file.file_path)
    links = hash({Enum.map(file.scan_contexts, & &1.argument_flows), file.live_renders})

    case Map.get(prior, path) do
      {^source, ^links, checks, packed} = row ->
        Scan.increment(:files_reused)
        Scan.increment(:checks_reused, checks)
        {:hit, path, row, Packed.read(packed)}

      row ->
        if match?({^source, _, _, _}, row), do: Scan.increment(:dependencies_changed)
        {:run, file, {path, source, links}}
    end
  end

  defp collect({:hit, path, row, groups}, {pending, rows}, _) do
    {groups, {pending, Map.put(rows, path, row)}}
  end

  defp collect({:run, _, {path, source, links}}, {[groups | rest], rows}, count) do
    checks = length(groups) * count
    row = {source, links, checks, Packed.new(Enum.reject(groups, &(&1 == [])))}
    {groups, {rest, Map.put(rows, path, row)}}
  end

  defp hash(term), do: :crypto.hash(:sha256, :erlang.term_to_binary(term))
end
