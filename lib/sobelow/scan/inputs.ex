defmodule Sobelow.Scan.Inputs do
  @moduledoc false

  # The ordinary engines support linked sources. A verification host instead
  # authorizes one root. Observe the scanner's actual reads (including misses)
  # so new templates, config, children and dependencies invalidate old results.
  @key {__MODULE__, :observer}

  def observer, do: Process.get(@key)

  def track(observer, fun) do
    previous = Process.put(@key, observer)

    try do
      fun.()
    after
      Process.put(@key, previous)
    end
  end

  def capture(root, fun) do
    table = :ets.new(__MODULE__, [:set, :public, write_concurrency: true])

    try do
      watch = {root, table}
      result = fun.(watch)

      case :ets.lookup(table, :error) do
        [] -> {:ok, result, :ets.tab2list(table)}
        [{_, reason}] -> {:error, reason}
      end
    after
      :ets.delete(table)
    end
  end

  def current?(root, manifest) do
    Enum.all?(manifest, fn {{kind, path}, expected} ->
      signature(kind, read(root, kind, path)) == expected
    end)
  end

  def read_file(path), do: access(:read, path)
  def ls(path), do: access(:ls, path)
  def stat(path), do: access(:stat, path)
  def lstat(path), do: access(:lstat, path)
  def exists?(path), do: match?({:ok, _}, stat(path))
  def dir?(path), do: match?({:ok, %{type: :directory}}, stat(path))
  def regular?(path), do: match?({:ok, %{type: :regular}}, stat(path))

  defp access(kind, path) do
    case observer() do
      nil -> ordinary(kind, path)
      {root, table} -> observe(table, root, kind, Path.expand(path))
    end
  end

  defp ordinary(:read, path), do: Sobelow.IO.read_file(path)
  defp ordinary(:ls, path), do: File.ls(path)
  defp ordinary(:stat, path), do: Sobelow.IO.stat(path)
  defp ordinary(:lstat, path), do: File.lstat(path)

  defp observe(table, root, kind, path) do
    result = read(root, kind, path)
    row = {{kind, path}, signature(kind, result)}

    if not :ets.insert_new(table, row) and :ets.lookup(table, elem(row, 0)) != [row],
      do: :ets.insert(table, {:error, :stale_scan})

    case result do
      {:error, :outside_workspace} ->
        :ets.insert(table, {:error, :outside_workspace})
        {:error, :eacces}

      {:error, reason} when reason != :enoent ->
        :ets.insert(table, {:error, :unreadable_input})
        result

      _ ->
        result
    end
  end

  defp signature(:read, {:ok, bytes}), do: :crypto.hash(:sha256, bytes)
  defp signature(:ls, {:ok, names}), do: Enum.sort(names)
  defp signature(_, {:ok, info}), do: info.type
  defp signature(_, error), do: error

  defp read(root, kind, path) do
    with :ok <- inside(root, path),
         {:ok, info} <- File.lstat(path) do
      case {kind, info.type} do
        {_, :symlink} -> {:error, :outside_workspace}
        {:read, :regular} -> File.read(path)
        {:ls, :directory} -> File.ls(path)
        {stat, _} when stat in [:stat, :lstat] -> {:ok, info}
        _ -> {:error, :einval}
      end
    end
  end

  # Check ancestors from the trusted root outward. Never follow a link to
  # inspect its target, including in a directory above an optional input.
  defp inside(root, root), do: :ok

  defp inside(root, path) do
    parent = Path.dirname(path)

    if parent != path and Path.type(Path.relative_to(path, root)) == :relative do
      with :ok <- inside(root, parent) do
        case File.lstat(parent) do
          {:ok, %{type: :directory}} -> :ok
          {:ok, _} -> {:error, :outside_workspace}
          error -> error
        end
      end
    else
      {:error, :outside_workspace}
    end
  end
end
