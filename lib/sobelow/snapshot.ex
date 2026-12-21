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
  alias Sobelow.Scan.{Cache, Packed}

  # Bump the schema when the shape or meaning of a local artifact changes.
  @version {5, System.version(), System.otp_release()}
  @derive {Inspect, only: [:version]}
  defstruct version: @version, projects: %{}
  @opaque t :: %__MODULE__{}

  @doc false
  @spec with_previous(Sobelow.Request.t(), (-> result)) :: result when result: term()
  defdelegate with_previous(request, fun), to: Cache

  @doc false
  @spec finish() :: {{Path.t(), Path.t(), boolean()}, map()} | nil
  defdelegate finish(), to: Cache

  @doc false
  @spec collect(Sobelow.Request.t(), [map()]) :: t() | nil
  def collect(%{snapshot: false}, _), do: nil
  def collect(_, segments), do: %__MODULE__{projects: Map.new(segments, & &1.artifacts)}

  @doc false
  # Read and hash in parallel. Workers prepare changed files. Hits use the
  # coordinator's retained artifacts without sending them to a worker.
  @spec prepare([Path.t()], atom(), (Path.t() -> result)) :: [result] when result: term()
  def prepare(paths, kind, fun) do
    cache = Cache.previous()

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
  @spec derive(atom(), Path.t(), Macro.t() | {}, (-> result)) :: result when result: term()
  def derive(_, _, {}, fun), do: fun.()

  def derive(kind, path, _ast, fun) do
    {:ok, result} = fetch(kind, path, fn -> {:ok, fun.()} end)
    result
  end

  @doc false
  @spec fetch(atom(), Path.t(), (-> result)) :: result when result: term()
  def fetch(kind, path, fun) do
    if Scan.next?() and Scan.env(:snapshot) and Cache.keep_syntax?(path) do
      case digest(path) do
        hash when is_binary(hash) -> reuse({kind, Path.expand(path)}, hash, fun)
        _ -> fun.()
      end
    else
      fun.()
    end
  end

  @doc false
  @spec digest(Path.t()) :: binary() | {:error, File.posix()}
  def digest(path) do
    Scan.fetch({:digest, Path.expand(path)}, fn ->
      with {:ok, content} <- Scan.source(path), do: :crypto.hash(:sha256, content)
    end)
  end

  defp reuse(key, digest, fun) do
    case Map.get(Cache.previous(), key) do
      {^digest, value} ->
        Cache.retain(key)
        Scan.increment(:snapshot_hits)
        {:ok, Packed.read(value)}

      _ ->
        Scan.increment(:snapshot_misses)

        with {:ok, value} <- fun.() do
          Cache.put(key, {digest, pack(key, value)})
          {:ok, value}
        end
    end
  end

  # Both artifacts already contain packed scopes and definitions. A long-lived
  # incremental caller can reuse them directly without inflating each file.
  defp pack({kind, _}, value) when kind in [:metadata, :handoffs] do
    if Scan.incremental?(), do: value, else: Packed.new(value)
  end

  defp pack(_, value), do: Packed.new(value)
end
