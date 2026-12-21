defmodule Sobelow.Incremental do
  @moduledoc """
  Opaque, immutable cache for successive `Sobelow.scan/1` calls.

      opts = [root: ".", max_cache_bytes: 64 * 1024 * 1024, timeout_ms: 10_000]
      {:ok, first} = Sobelow.scan([incremental: true] ++ opts)
      Sobelow.scan([incremental: first.incremental || true] ++ opts)

  Each request reads current inputs, rebuilds the project index and checks
  dependencies before reusing evidence and function results. Project checks,
  external templates, configuration, lockfiles, suppressions and policy run
  again. Requests with rule packs reuse only file-local preparation.

  The caller decides which result to keep. A partial, empty or failed report
  has no incremental cache. A timeout or cancellation returns a
  `Sobelow.ScanError` without a report. It is safe to retry with an older
  successful cache, including concurrently.

  `max_cache_bytes` bounds the external term size of the returned cache.
  When space runs out, entries are evicted and rebuilt as needed. The limit
  covers neither working memory nor caches still held by the caller.
  `report.stats` includes `:cache_bytes` and the number of `:evictions`.
  A zero budget retains nothing. Both limits default to `:infinity`.

  Keep caches in trusted process memory. They can contain sensitive source
  and literals. Never load one from an untrusted input or persist it to disk.
  """

  alias Sobelow.Incremental.Budget
  alias Sobelow.{Registry, Scan, Snapshot}
  alias Sobelow.Scan.{Cache, Packed}

  @schema 1
  @package_version Mix.Project.config()[:version]
  @derive {Inspect, only: [:version]}
  defstruct [:version, projects: %{}]
  @opaque t :: %__MODULE__{}

  # Only a standalone incremental cache can be reused outside the feedback
  # session that owns a saved observation.
  @doc false
  @spec previous(term()) :: t() | nil
  def previous(%__MODULE__{} = cache), do: cache
  def previous(_), do: nil

  @doc false
  @spec prepare(Sobelow.Request.t()) :: Sobelow.Request.t()
  def prepare(%{incremental: false} = request), do: request

  def prepare(request) do
    schema = {@schema, @package_version, %Snapshot{}.version}
    version = {schema, implementation()}

    case request.incremental do
      %__MODULE__{version: ^version} -> request
      _ -> %{request | incremental: %__MODULE__{version: version}}
    end
  end

  # Catch recompilation in the same VM, even when the package version
  # stays the same. A bare code path may have no loaded application spec.
  @doc false
  @spec implementation() :: binary()
  def implementation do
    modules =
      Application.spec(:sobelow, :modules) ||
        [
          __MODULE__,
          Registry,
          Sobelow.Parse.Flow.Eval,
          Sobelow.Parse.Propagation,
          Sobelow.Parse.UncheckedTerms,
          Sobelow.Parse.UncheckedTerms.Defaults,
          Sobelow.Parse.UncheckedTerms.Limits,
          Sobelow.Parse.UncheckedTerms.Reachability
          | Enum.flat_map(Registry.categories(), &Registry.checks/1)
        ]

    hash(Enum.map(modules, &{&1, &1.module_info(:md5)}))
  end

  @doc false
  @spec collect(Sobelow.Report.t(), Sobelow.Request.t(), [map()]) :: Sobelow.Report.t()
  def collect(report, %{incremental: false}, _), do: report

  def collect(report, request, segments) do
    {next, bytes, evictions} =
      if report.status == :complete do
        projects =
          for %{artifacts: {key, items}} <- segments,
              map_size(items) > 0,
              into: %{},
              do: {key, items}

        Budget.fit(%{request.incremental | projects: projects}, request.max_cache_bytes)
      else
        {nil, 0, 0}
      end

    stats = Map.merge(report.stats, %{cache_bytes: bytes, evictions: evictions})
    %{report | incremental: next, stats: stats}
  end

  @doc false
  @spec functions(Sobelow.Program.t(), (map(), ([Path.t()] -> map()) -> [Sobelow.Finding.t()])) ::
          [[Sobelow.Finding.t()]]
  def functions(program, run) do
    cond do
      not Scan.incremental?() ->
        run_all(program.files, run)

      reliable?() ->
        schedule(program, run)

      true ->
        Scan.increment(:fallbacks)
        Scan.increment(:files_checked, length(program.files))
        run_all(program.files, run)
    end
  end

  defp run_all(files, run), do: Scan.map(files, fn file -> run.(file, &Scan.templates/1) end)

  @doc false
  @spec reliable?() :: boolean()
  def reliable? do
    Enum.all?(Scan.report().diagnostics, &(&1.status in [:missing_router, :invalid_directive]))
  end

  defp schedule(program, run) do
    selection = hash({program.app_name, program.functions})
    plan = Enum.map(program.files, &lookup(&1, selection, program.templates))
    changed = for {:run, file, _} <- plan, do: file
    Scan.increment(:files_checked, length(changed))

    # Only schedule misses. Reinsert them in discovery order before
    # occurrence identity, fingerprint skips and reviews are applied.
    pending = Scan.map(changed, &track_templates(&1, run))
    count = length(program.functions)
    {groups, []} = Enum.map_reduce(plan, pending, &collect_file(&1, &2, count, program.templates))
    groups
  end

  defp lookup(file, selection, templates) do
    key = {:checks, file.file_path}
    source = Snapshot.digest(file.file_path)
    links = hash({Enum.map(file.scan_contexts, & &1.argument_flows), file.live_renders})
    input = {selection, source, links}

    with {^input, paths, digest, checks, packed} <- Map.get(Cache.previous(), key),
         true <- digest == template_digest(templates, paths) do
      Cache.retain(key)
      Scan.increment(:files_reused)
      Scan.increment(:checks_reused, checks)
      {:hit, packed}
    else
      miss ->
        if miss == false or match?({{^selection, ^source, _}, _, _, _, _}, miss),
          do: Scan.increment(:dependencies_changed)

        {:run, file, {key, input}}
    end
  end

  # Remember every requested path, including higher priority candidates
  # which did not exist. The callback is local to this file's worker.
  defp track_templates(file, run) do
    ref = make_ref()

    templates = fn paths ->
      Process.put(ref, paths ++ Process.get(ref, []))
      Scan.templates(paths)
    end

    try do
      {run.(file, templates), Enum.uniq(Process.get(ref, []))}
    after
      Process.delete(ref)
    end
  end

  defp template_digest(_, []), do: nil
  defp template_digest(templates, paths), do: hash(Map.take(templates, paths))

  defp collect_file({:hit, packed}, pending, _, _), do: {Packed.read(packed), pending}

  defp collect_file({:run, _, {key, input}}, [{groups, paths} | rest], count, templates) do
    checks = length(groups) * count
    packed = Packed.new(Enum.reject(groups, &(&1 == [])))
    Cache.put(key, {input, paths, template_digest(templates, paths), checks, packed})
    {groups, rest}
  end

  defp hash(term), do: :crypto.hash(:sha256, :erlang.term_to_binary(term))
end
