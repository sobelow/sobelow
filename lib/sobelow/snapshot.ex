defmodule Sobelow.Snapshot do
  @moduledoc """
  Optional, caller-owned inputs for repeated `Sobelow.scan/1` calls.

  Request `snapshot: true` once and pass `snapshot: report.snapshot` on a
  later call. Each scan still reads the files, recomputes links across
  files and runs the selected rules and policy. Only successful, file-local
  artifacts can be reused. Files absent from the new scan are dropped.

  Snapshots can contain sensitive AST and literal data. Keep them in memory
  with their trusted caller. They are opaque and not a serialization format.
  """

  alias Sobelow.Scan
  alias Sobelow.Scan.Packed

  # Bump the schema when the shape or meaning of a local artifact changes.
  @version {5, System.version(), System.otp_release()}
  @derive {Inspect, only: [:version]}
  defstruct version: @version, projects: %{}
  @opaque t :: %__MODULE__{}

  @doc false
  def with_previous(
        %{snapshot: %__MODULE__{version: @version, projects: projects}} = request,
        fun
      ) do
    # The coordinator keeps the original immutable terms. Copying a whole
    # snapshot into ETS and back can cost more than parsing small files.
    key = {__MODULE__, Scan.current()}
    Process.put(key, Map.get(projects, project(request.root, request.skip), %{}))

    try do
      fun.()
    after
      Process.delete(key)
    end
  end

  def with_previous(_, fun), do: fun.()

  defp previous, do: Process.get({__MODULE__, Scan.current()}, %{})
  defp project(root, skip), do: {Path.expand(root), root, skip}

  @doc false
  def finish do
    if Scan.env(:snapshot) do
      table = Scan.current()
      retained = :ets.select(table, [{{{:retained, :"$1"}, true}, [], [:"$1"]}])
      cached = Map.take(previous(), retained)

      items =
        for {{:artifact, key}, value} <- :ets.match_object(table, {{:artifact, :_}, :_}),
            into: cached,
            do: {key, value}

      {project(Scan.env(:root), Scan.env(:skip)), items}
    end
  end

  @doc false
  def collect(%{snapshot: false}, _), do: nil
  def collect(_, segments), do: %__MODULE__{projects: Map.new(segments, & &1.artifacts)}

  @doc false
  # Read and hash in parallel. Workers prepare changed files. Hits use the
  # coordinator's retained artifacts without sending them to a worker.
  def prepare(paths, kind, fun) do
    cache = previous()

    if map_size(cache) == 0 do
      Scan.map(paths, fun)
    else
      paths
      |> Enum.map(fn path ->
        {expected, _} = Map.get(cache, {kind, Path.expand(path)}, {nil, nil})
        {path, expected}
      end)
      |> Scan.map(fn {path, expected} ->
        if expected && digest(path) == expected, do: {:hit, path}, else: {:prepared, fun.(path)}
      end)
      |> Enum.map(fn
        {:hit, path} -> fun.(path)
        {:prepared, value} -> value
      end)
    end
  end

  @doc false
  def derive(_, _, {}, fun), do: fun.()

  def derive(kind, path, _ast, fun) do
    {:ok, result} = fetch(kind, path, fn -> {:ok, fun.()} end)
    result
  end

  @doc false
  def fetch(kind, path, fun) do
    if Scan.next?() and Scan.env(:snapshot) do
      case digest(path) do
        hash when is_binary(hash) -> reuse({kind, Path.expand(path)}, hash, fun)
        _ -> fun.()
      end
    else
      fun.()
    end
  end

  @doc false
  def digest(path) do
    Scan.fetch({:digest, Path.expand(path)}, fn ->
      with {:ok, content} <- Scan.source(path), do: :crypto.hash(:sha256, content)
    end)
  end

  defp reuse(key, digest, fun) do
    table = Scan.current()

    case Map.get(previous(), key) do
      {^digest, value} ->
        :ets.insert(table, {{:retained, key}, true})
        Scan.increment(:snapshot_hits)
        {:ok, Packed.read(value)}

      _ ->
        Scan.increment(:snapshot_misses)

        with {:ok, value} <- fun.() do
          :ets.insert(table, {{:artifact, key}, {digest, Packed.new(value)}})
          {:ok, value}
        end
    end
  end
end
