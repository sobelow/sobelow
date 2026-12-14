defmodule Sobelow.Editor.Workspace do
  @moduledoc false
  use GenServer

  alias Sobelow.Editor.Diagnostics

  def open(options, related?, publish, scan \\ &Sobelow.scan/1) do
    {:ok, pid} = GenServer.start_link(__MODULE__, {options, related?, publish, scan})
    refresh(pid)
    pid
  end

  def refresh(pid), do: GenServer.call(pid, :refresh, :infinity)
  def close(pid), do: GenServer.stop(pid)

  @impl true
  def init({options, related?, publish, scan}) do
    {:ok,
     %{
       options: options,
       related?: related?,
       scan: scan,
       publish: publish,
       published: %{},
       generation: 0,
       running: nil,
       worker: nil
     }}
  end

  @impl true
  def handle_call(:refresh, _from, state) do
    state = %{state | generation: state.generation + 1}
    {:reply, :ok, if(state.running, do: state, else: start_scan(state))}
  end

  defp start_scan(%{worker: nil} = state) do
    owner = self()
    %{options: options, related?: related?, scan: scan} = state

    run = fn snapshot ->
      {entries, next} =
        case scan.(Keyword.put(options, :snapshot, snapshot)) do
          {:ok, report} -> {Diagnostics.entries(report), report.snapshot}
          {:error, _} -> {Diagnostics.failure(options[:root]), true}
        end

      {Diagnostics.by_uri(entries, options[:root], related?), next}
    end

    worker =
      spawn_monitor(fn ->
        Process.monitor(owner)
        loop(owner, run, true)
      end)

    start_scan(%{state | worker: worker})
  end

  defp start_scan(%{worker: {pid, _}} = state) do
    send(pid, {:scan, state.generation})
    %{state | running: state.generation}
  end

  # Only the worker ever sees source, reports and snapshots. A stale
  # result can still provide content-keyed inputs for the next scan.
  defp loop(owner, run, snapshot, timeout \\ :infinity) do
    receive do
      {:scan, generation} ->
        {diagnostics, next} = run.(snapshot)
        send(owner, {:result, generation, diagnostics})
        loop(owner, run, next, 1000)

      {:DOWN, _, :process, ^owner, _} ->
        :ok
    after
      timeout ->
        # Release dead report data while idle, outside the save path.
        :erlang.garbage_collect()
        loop(owner, run, snapshot)
    end
  end

  @impl true
  def handle_info({:result, generation, diagnostics}, %{running: generation} = state) do
    {:noreply, finish(state, diagnostics)}
  end

  def handle_info({:DOWN, ref, :process, pid, _}, %{worker: {pid, ref}} = state) do
    failed = Diagnostics.failure(state.options[:root])
    result = Diagnostics.by_uri(failed, state.options[:root], false)
    {:noreply, finish(%{state | worker: nil}, result)}
  end

  # At most one scan and one pending revision. Saves during analysis
  # invalidate publication immediately, including clears and failures.
  defp finish(%{generation: n, running: n} = state, diagnostics) do
    publish(state, diagnostics)
    %{state | published: diagnostics, running: nil}
  end

  defp finish(state, _), do: start_scan(state)

  defp publish(state, current) do
    for uri <- Map.keys(state.published), not Map.has_key?(current, uri) do
      state.publish.(uri, [])
    end

    for {uri, items} <- current, state.published[uri] != items do
      state.publish.(uri, items)
    end
  end

  @impl true
  def terminate(reason, state) do
    if state.worker do
      {pid, ref} = state.worker
      Process.exit(pid, :kill)

      receive do
        {:DOWN, ^ref, :process, ^pid, _} -> :ok
      end
    end

    if reason == :normal, do: publish(state, %{})
  end
end
