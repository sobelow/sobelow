defmodule Sobelow.FindingLog do
  @moduledoc false

  use GenServer
  alias Sobelow.Render.Machine

  def start_link do
    GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
  end

  @batch_key {__MODULE__, :batch}

  def with_batch(fun) do
    if Process.get(@batch_key) do
      fun.()
    else
      Process.put(@batch_key, %{entries: [], sources: %{}})

      try do
        fun.()
      after
        batch = Process.delete(@batch_key)
        if batch.entries != [], do: GenServer.call(__MODULE__, {:add_batch, batch}, :infinity)
      end
    end
  end

  def add({details, finding, metadata}, severity) do
    batch = Process.get(@batch_key) || %{entries: [], sources: %{}}
    source = finding.fun_source

    reference =
      if source != nil do
        Sobelow.FunctionAnalysis.fetch(source, :finding_source, &make_ref/0)
      end

    entry = {details, %{finding | fun_source: nil}, metadata, reference}

    batch = %{
      batch
      | entries: [{severity, entry} | batch.entries],
        sources:
          if(reference, do: Map.put_new(batch.sources, reference, source), else: batch.sources)
    }

    if Process.get(@batch_key) do
      Process.put(@batch_key, batch)
    else
      GenServer.call(__MODULE__, {:add_batch, batch}, :infinity)
    end

    :ok
  end

  def log, do: read_log(true)
  def counts, do: GenServer.call(__MODULE__, :counts)

  defp read_log(sources?) do
    {findings, sources} = GenServer.call(__MODULE__, {:log, sources?})

    Map.new(findings, fn {severity, list} ->
      {severity,
       Enum.map(list, fn {details, finding, metadata, reference} ->
         {details, %{finding | fun_source: Map.get(sources, reference)}, metadata}
       end)}
    end)
  end

  def json(vsn), do: Machine.json(read_log(false), vsn)

  def sarif(vsn) do
    Machine.sarif(
      read_log(false),
      vsn,
      Sobelow.Scan.normalized_root(),
      Sobelow.Scan.report().diagnostics,
      true
    )
  end

  def sarif_results, do: Machine.sarif_results(read_log(false), Sobelow.Scan.normalized_root())

  def quiet, do: counts() |> Map.values() |> Enum.sum() |> Machine.quiet()

  def github do
    workspace = System.get_env("GITHUB_WORKSPACE")
    base = if workspace in [nil, ""], do: File.cwd!(), else: Path.expand(workspace)
    Machine.github(read_log(false), Sobelow.Utils.get_root(), base)
  end

  defdelegate format_json(data), to: Machine

  def init(:ok) do
    {:ok,
     %{
       findings: %{high: [], medium: [], low: []},
       counts: %{high: 0, medium: 0, low: 0},
       sources: %{},
       sorted: nil
     }}
  end

  def handle_call({:add_batch, batch}, _from, state) do
    {findings, counts} =
      Enum.reduce(Enum.reverse(batch.entries), {state.findings, state.counts}, fn {severity,
                                                                                   entry},
                                                                                  {findings,
                                                                                   counts} ->
        {Map.update!(findings, severity, &[entry | &1]), Map.update!(counts, severity, &(&1 + 1))}
      end)

    {:reply, :ok,
     %{
       state
       | findings: findings,
         counts: counts,
         sources: Map.merge(state.sources, batch.sources),
         sorted: nil
     }}
  end

  def handle_call(:counts, _from, state), do: {:reply, state.counts, state}

  def handle_call({:log, sources?}, _from, state) do
    sorted =
      state.sorted ||
        Map.new(state.findings, fn {severity, list} ->
          {severity, Machine.sort_findings(list)}
        end)

    sources = if sources?, do: state.sources, else: %{}
    {:reply, {sorted, sources}, %{state | sorted: sorted}}
  end

  @doc false
  # Prints every txt finding at the end of the scan, in a stable order.
  #
  # Findings used to print as they arrived, which under parallel scanning is
  # whatever order the tasks happened to finish — the same project could produce
  # a different report on each run, defeating diffing between runs.
  def print_txt do
    %{high: highs, medium: meds, low: lows} = log()

    (highs ++ meds ++ lows)
    |> Machine.sort_findings()
    |> Enum.each(fn {_details, finding, custom_metadata} ->
      case custom_metadata do
        nil -> Sobelow.Print.do_print_finding_metadata(finding)
        headers -> Sobelow.Print.do_print_custom_finding_metadata(finding, headers)
      end
    end)
  end
end
