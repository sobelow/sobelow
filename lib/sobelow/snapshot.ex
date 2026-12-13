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

  # Bump the schema when the shape or meaning of a local artifact changes.
  @version {1, System.version(), System.otp_release()}
  @derive {Inspect, only: [:version]}
  defstruct version: @version, projects: %{}
  @opaque t :: %__MODULE__{}

  @doc false
  def start(%{snapshot: %__MODULE__{version: @version, projects: projects}} = request) do
    table = Scan.current()

    for {key, digest, value} <- Map.get(projects, project(request), []) do
      :ets.insert(table, {{:artifact, key}, digest, value, false})
    end

    :ok
  end

  def start(_), do: :ok

  defp project(request), do: {Path.expand(request.root), request.root, request.skip}

  @doc false
  def finish do
    if Scan.env(:snapshot) do
      for {{:artifact, key}, digest, value, true} <-
            :ets.match_object(Scan.current(), {{:artifact, :_}, :_, :_, true}),
          do: {key, digest, value}
    end
  end

  @doc false
  def collect(%{snapshot: false}, _), do: nil

  def collect(request, segments) do
    projects =
      for segment <- segments, into: %{} do
        root =
          case segment.project.path do
            "." -> request.root
            path -> Path.join(request.root, path)
          end

        {project(%{request | root: root}), segment.artifacts}
      end

    %__MODULE__{projects: projects}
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
      absolute = Path.expand(path)

      digest =
        Scan.fetch({:digest, absolute}, fn ->
          with {:ok, content} <- Scan.source(path), do: :crypto.hash(:sha256, content)
        end)

      if is_binary(digest), do: reuse({:artifact, {kind, absolute}}, digest, fun), else: fun.()
    else
      fun.()
    end
  end

  defp reuse(key, digest, fun) do
    table = Scan.current()

    case :ets.lookup(table, key) do
      [{_, ^digest, value, _}] ->
        :ets.update_element(table, key, {4, true})
        Scan.increment(:snapshot_hits)
        {:ok, value}

      _ ->
        Scan.increment(:snapshot_misses)

        with {:ok, value} <- fun.() do
          :ets.insert(table, {key, digest, value, true})
          {:ok, value}
        end
    end
  end
end
