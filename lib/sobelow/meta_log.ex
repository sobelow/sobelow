defmodule Sobelow.MetaLog do
  @moduledoc false

  use GenServer

  @doc "Start the legacy template index for one scan."
  @spec start_link() :: GenServer.on_start()
  def start_link do
    GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
  end

  @doc "Replace the template index with metadata keyed by path."
  @spec add_templates(map()) :: :ok
  def add_templates(templates) do
    GenServer.call(__MODULE__, {:add, templates}, :infinity)
  end

  @doc "Return metadata for all indexed templates."
  @spec get_templates() :: map()
  def get_templates do
    GenServer.call(__MODULE__, :get_templates)
  end

  @doc "Return only the indexed paths requested by a render check."
  @spec get_templates([Path.t()]) :: map()
  def get_templates(paths) do
    GenServer.call(__MODULE__, {:get_templates, paths})
  end

  @doc "Initialize an empty template index."
  @spec init(:ok) :: {:ok, map()}
  def init(:ok) do
    {:ok, %{:templates => %{}}}
  end

  @spec handle_call(term(), GenServer.from(), map()) :: {:reply, term(), map()}
  def handle_call({:add, templates}, _from, log) do
    {:reply, :ok, Map.put(log, :templates, templates)}
  end

  def handle_call(:get_templates, _from, log) do
    {:reply, log.templates, log}
  end

  def handle_call({:get_templates, paths}, _from, log) do
    {:reply, Map.take(log.templates, paths), log}
  end
end
