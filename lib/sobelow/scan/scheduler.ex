defmodule Sobelow.Scan.Scheduler do
  @moduledoc false
  use GenServer

  # Only the worker sees the evolving cache. The coordinator can accept
  # saves while a scan or an interactive request is still running.
  @doc """
  Start a linked coordinator and schedule an initial refresh. The worker owns the evolving
  cache.
  """
  @spec open((term(), term() -> {term(), term()}), (term(), term() -> term()), (-> term())) ::
          pid()
  def open(run, publish, failure) do
    {:ok, pid} = GenServer.start_link(__MODULE__, {run, publish, failure})
    refresh(pid)
    pid
  end

  @doc "Request the latest saved revision, coalescing saves while a worker is busy."
  @spec refresh(pid()) :: :ok
  def refresh(pid), do: GenServer.call(pid, :refresh, :infinity)

  @doc "Ask an idle worker for a result, rejecting replies invalidated by edits or shutdown."
  @spec request(pid(), term()) :: {:ok, term()} | {:error, :busy | :closed | :stale_scan}
  def request(pid, data), do: GenServer.call(pid, {:request, data}, :infinity)

  @doc "Stop the workspace and optionally publish an empty result to clear diagnostics."
  @spec close(pid(), boolean()) :: :ok
  def close(pid, clear?), do: GenServer.call(pid, {:close, clear?}, :infinity)

  @impl true
  def init({run, publish, failure}) do
    {:ok,
     %{
       run: run,
       publish: publish,
       failure: failure,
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

  def handle_call({:request, data}, from, %{running: nil} = state) do
    {:noreply, start_work(state, data, from)}
  end

  def handle_call({:request, _}, _from, state), do: {:reply, {:error, :busy}, state}

  def handle_call({:close, clear?}, _from, state) do
    if clear?, do: state.publish.(state.published, %{})
    if state.running, do: reply(state.running, {:error, :closed})
    {:stop, :normal, :ok, state}
  end

  defp start_scan(state), do: start_work(state, :refresh, :refresh)

  defp start_work(%{worker: nil} = state, data, from) do
    owner = self()
    run = state.run

    worker =
      spawn_monitor(fn ->
        Process.monitor(owner)
        loop(owner, run, nil)
      end)

    start_work(%{state | worker: worker}, data, from)
  end

  defp start_work(%{worker: {pid, _}} = state, data, from) do
    send(pid, {:scan, state.generation, data})
    %{state | running: {state.generation, from}}
  end

  defp loop(owner, run, cache, timeout \\ :infinity) do
    receive do
      {:scan, generation, data} ->
        {answer, next} = run.(data, cache)
        send(owner, {:result, generation, answer})
        loop(owner, run, next, 1000)

      {:DOWN, _, :process, ^owner, _} ->
        :ok
    after
      timeout ->
        # Release dead report data while idle, outside the save path.
        :erlang.garbage_collect()
        loop(owner, run, cache)
    end
  end

  @impl true
  def handle_info({:result, generation, answer}, %{running: {generation, _}} = state) do
    {:noreply, finish(state, answer)}
  end

  def handle_info({:DOWN, ref, :process, pid, _}, %{worker: {pid, ref}} = state) do
    {:noreply, finish(%{state | worker: nil}, state.failure.())}
  end

  # At most one scan and one pending revision. Saves during analysis
  # invalidate publication immediately, including clears and failures.
  defp finish(%{generation: n, running: {n, :refresh}} = state, answer),
    do: publish(state, answer)

  defp finish(%{running: nil} = state, answer), do: publish(state, answer)

  defp finish(%{generation: n, running: {n, _}} = state, answer) do
    reply(state.running, {:ok, answer})
    %{state | running: nil}
  end

  defp finish(state, _) do
    reply(state.running, {:error, :stale_scan})
    start_scan(state)
  end

  defp reply({_, :refresh}, _), do: :ok
  defp reply({_, from}, result), do: GenServer.reply(from, result)

  defp publish(state, current) do
    state.publish.(state.published, current)
    %{state | published: current, running: nil}
  end

  @impl true
  def terminate(_reason, state) do
    if state.worker do
      {pid, ref} = state.worker
      Process.exit(pid, :kill)

      receive do
        {:DOWN, ^ref, :process, ^pid, _} -> :ok
      end
    end
  end
end
