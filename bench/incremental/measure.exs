# Run only from python3 -m bench.incremental.measure on its disposable generated project.

defmodule Sobelow.Benchmark.Edits do
  @moduledoc false

  @linker {Sobelow.Parse.Flow, :attach, 2}

  def run([root, mode, edits, clients]) do
    {:module, _} = Code.ensure_loaded(Sobelow.Parse.Flow)
    1 = :erlang.trace_pattern(@linker, true, [:call_time])
    workspace = File.dir?(Path.join(root, "apps"))
    opts = [root: root, workspace: workspace, router: :none, strict: true, exit: :high]
    project = if workspace, do: Path.join(root, "apps/a"), else: root
    path = Path.join(project, "lib/entry.ex")
    caller = File.read!(path)
    true = String.contains?(caller, "defmodule Bench.Entry do")
    literal = String.replace(caller, ~s|params["file"]|, ~s|"fixed"|)
    clients = String.to_integer(clients)
    {initial, cache} = request(mode, opts, nil)

    {samples, retained} =
      Enum.map_reduce(1..String.to_integer(edits), cache, fn edit, previous ->
        File.write!(path, if(rem(edit, 2) == 1, do: literal, else: caller))
        batch(mode, opts, previous, clients)
      end)

    # Keep the last generation reachable across collection and RSS sampling.
    :erlang.garbage_collect()
    {rss, 0} = System.cmd("ps", ["-o", "rss=", "-p", System.pid()])
    bytes = if retained, do: :erlang.external_size(retained), else: 0

    IO.puts(
      Jason.encode!(%{
        initial: initial,
        samples: List.flatten(samples),
        rss_kib: String.to_integer(String.trim(rss)),
        cache_bytes: bytes
      })
    )
  end

  defp batch(mode, opts, previous, 1), do: request(mode, opts, previous)

  # Concurrent callers share one immutable input. Only the first successor
  # survives the batch. The driver makes no writes until all readers return.
  defp batch(mode, opts, previous, clients) do
    results =
      1..clients
      |> Task.async_stream(
        fn id ->
          opts = Keyword.put(opts, :threshold, if(rem(id, 2) == 0, do: :high, else: :low))
          {sample, next} = request(mode, opts, previous)
          {sample, if(id == 1, do: next)}
        end,
        timeout: :infinity,
        max_concurrency: clients
      )
      |> Enum.map(fn {:ok, result} -> result end)

    {samples, [next | _]} = Enum.unzip(results)
    {samples, next}
  end

  defp request(mode, opts, previous) do
    :erlang.trace(self(), true, [:call])
    before = link_time()
    {us, {report, next}} = :timer.tc(fn -> scan(mode, opts, previous) end)
    linked = link_time() - before
    :complete = report.status
    [] = report.diagnostics

    # Compare the whole report across VMs, including suppressed occurrences
    # and private evidence. Send the digest and aggregate measurements.
    bytes =
      :erlang.term_to_binary(Map.drop(report, [:snapshot, :incremental, :stats]), [:deterministic])

    {%{
       ms: us / 1000,
       link_ms: linked / 1000,
       digest: Base.encode16(:crypto.hash(:sha256, bytes)),
       scanned: report.counts.scanned,
       grades: Enum.map(report.findings, & &1.confidence),
       exit: report.exit_status,
       reads: report.stats.source_reads,
       parses: Map.get(report.stats, :ast_parses, 0),
       checks: Map.get(report.stats, :checks_run, 0),
       reused: Map.get(report.stats, :checks_reused, 0),
       flow_evaluated: Map.get(report.stats, :flow_files_evaluated, 0),
       flow_reused: Map.get(report.stats, :flow_files_reused, 0),
       changed: Map.get(report.stats, :dependencies_changed, 0)
     }, next}
  end

  # Collect per-coordinator BEAM call time, including each umbrella child.
  # This instrumentation belongs only to the disposable benchmark VM.
  defp link_time do
    {:call_time, totals} = :erlang.trace_info(@linker, :call_time)
    {_, _, seconds, micros} = List.keyfind(totals, self(), 0, {nil, 0, 0, 0})
    seconds * 1_000_000 + micros
  end

  defp scan("incremental", opts, cache) do
    {:ok, report} = Sobelow.scan([incremental: cache || true] ++ opts)
    {report, report.incremental}
  end

  defp scan(mode, opts, cache) do
    snapshot = if mode == "snapshot", do: cache || true, else: false
    {:ok, report} = Sobelow.scan([snapshot: snapshot] ++ opts)
    {report, report.snapshot}
  end
end

Sobelow.Benchmark.Edits.run(System.argv())
