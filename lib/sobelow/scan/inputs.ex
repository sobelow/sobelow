defmodule Sobelow.Scan.Inputs do
  @moduledoc false

  # The ordinary engines support linked sources. A verification host instead
  # authorizes one root. Observe the scanner's actual reads (including misses)
  # so new templates, config, children and dependencies invalidate old results.
  @key {__MODULE__, :observer}

  @typedoc "Verification root and the table that records filesystem observations."
  @type observer :: {Path.t(), :ets.tid()}
  @typep kind :: :read | :stat | :lstat | :ls | :unselected
  @typep signature :: binary() | [String.t()] | atom() | {:link, Path.t()} | {:error, atom()}
  @typedoc "The observed input paths and signatures used to check freshness at handoff."
  @type manifest :: [{{kind(), Path.t()}, signature()}]
  @typep stat_result :: {:ok, File.Stat.t()} | {:error, File.posix()}
  @type entry_result :: stat_result() | {:ok, %{type: :regular, link: Path.t()}}

  @doc "Return the filesystem observer bound to this worker."
  @spec observer() :: observer() | nil
  def observer, do: Process.get(@key)

  @doc "Attach a verification observer during a callback and restore the previous one on exit."
  @spec track(observer() | nil, (-> result)) :: result when result: term()
  def track(observer, fun) do
    previous = Process.put(@key, observer)

    try do
      fun.()
    after
      Process.put(@key, previous)
    end
  end

  @doc """
  Collect a manifest of reads and absent inputs, rejecting inconsistent or unauthorized
  observations.
  """
  @spec capture(Path.t(), (observer() -> result)) ::
          {:ok, result, manifest()}
          | {:error, :stale_scan | :outside_workspace | :unreadable_input}
        when result: term()
  def capture(root, fun) do
    table = :ets.new(__MODULE__, [:set, :public, write_concurrency: true])

    try do
      watch = {root, table}
      result = fun.(watch)

      case :ets.lookup(table, :error) do
        [] -> {:ok, result, manifest(table)}
        [{_, reason}] -> {:error, reason}
      end
    after
      :ets.delete(table)
    end
  end

  # A successful content check revalidates the file type and every
  # ancestor. Avoid a second walk for the matching discovery stat. Keep
  # misses, inconsistent observations and link spellings independently.
  defp manifest(table) do
    Enum.reject(:ets.tab2list(table), fn
      {{kind, path}, :regular} when kind in [:stat, :lstat, :unselected] ->
        match?([{_, digest}] when is_binary(digest), :ets.lookup(table, {:read, path}))

      {{kind, path}, :directory} when kind in [:stat, :lstat, :unselected] ->
        match?([{_, names}] when is_list(names), :ets.lookup(table, {:ls, path}))

      _ ->
        false
    end)
  end

  @doc "Recheck all observed paths and signatures before handing off a verification result."
  @spec current?(Path.t(), manifest()) :: boolean()
  def current?(root, manifest) when length(manifest) >= 128 do
    # Validate content and all ancestors again, even for neighboring files.
    # Bound outstanding work and stop the stream on the first stale batch.
    manifest
    |> Enum.chunk_every(32)
    |> Task.async_stream(&current?(root, &1),
      max_concurrency: min(8, System.schedulers_online()),
      ordered: false,
      timeout: :infinity
    )
    |> Enum.all?(&(&1 == {:ok, true}))
  end

  def current?(root, manifest) do
    Enum.all?(manifest, fn {{kind, path}, expected} ->
      signature(kind, read(root, kind, path)) == expected
    end)
  end

  @doc "Read regular file bytes, recording a content signature under verification."
  @spec read_file(Path.t()) :: {:ok, binary()} | {:error, File.posix()}
  def read_file(path), do: access(:read, path)

  @doc "List directory entries, tracking additions and removals under verification."
  @spec ls(Path.t()) :: {:ok, [String.t()]} | {:error, File.posix()}
  def ls(path), do: access(:ls, path)

  @doc "Inspect a selected input using the active workspace policy."
  @spec stat(Path.t()) :: stat_result()
  def stat(path), do: access(:stat, path)

  @doc """
  Inspect a discovery candidate, allowing a direct in-root file link only when unselected.
  """
  @spec entry(Path.t(), boolean()) :: entry_result()
  def entry(path, true), do: stat(path)
  def entry(path, false), do: access(:unselected, path)

  @doc "Inspect a path without following its final symlink."
  @spec lstat(Path.t()) :: stat_result()
  def lstat(path), do: access(:lstat, path)

  @doc "Check whether a path can be inspected and record missing paths during verification."
  @spec exists?(Path.t()) :: boolean()
  def exists?(path), do: match?({:ok, _}, stat(path))

  @doc "Check for an accessible directory through the current observer."
  @spec dir?(Path.t()) :: boolean()
  def dir?(path), do: match?({:ok, %{type: :directory}}, stat(path))

  @doc "Check for an accessible regular file through the current observer."
  @spec regular?(Path.t()) :: boolean()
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
  defp ordinary(:unselected, path), do: Sobelow.IO.stat(path)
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
  defp signature(:unselected, {:ok, %{link: link}}), do: {:link, link}
  defp signature(_, {:ok, info}), do: info.type
  defp signature(_, error), do: error

  defp read(root, kind, path) do
    with :ok <- inside(root, path),
         {:ok, info} <- link_info(path) do
      case {kind, info.type} do
        {:unselected, :symlink} -> unselected_link(root, path)
        {_, :symlink} -> {:error, :outside_workspace}
        {:read, :regular} -> File.read(path)
        {:ls, :directory} -> File.ls(path)
        {stat, _} when stat in [:stat, :lstat, :unselected] -> {:ok, info}
        _ -> {:error, :einval}
      end
    end
  end

  # The observer only needs file type and device/inode information. A
  # raw lookup avoids serializing all workers through the file server
  # and converting timestamps to local time at every directory level.
  defp link_info(path) do
    with {:ok, stat} <- :file.read_link_info(path, [:raw, time: :posix]) do
      {:ok, File.Stat.from_record(stat)}
    end
  end

  # An unselected name could still be a directory containing source files.
  # Accept only a direct link to an in-root regular file. Check the components
  # without dereferencing a link or reading the file. Recheck the spelling
  # and type at handoff, so a retarget or replacement invalidates the result.
  defp unselected_link(root, path) do
    with {:ok, link} <- File.read_link(path),
         {:ok, target} <- link_path(root, Path.dirname(path), link),
         {:ok, %{type: :regular}} <- read(root, :stat, target) do
      {:ok, %{type: :regular, link: link}}
    else
      _ -> {:error, :outside_workspace}
    end
  end

  # Normalizing ".." after a component could conceal a linked ancestor.
  # Leading parent references start in the already checked source directory.
  defp link_path(root, dir, link) do
    {prefix, tail} = Enum.split_while(Path.split(link), &(&1 in [".", ".."]))
    levels = if dir == root, do: 0, else: length(Path.split(Path.relative_to(dir, root)))

    if ".." in tail or Enum.count(prefix, &(&1 == "..")) > levels or
         Path.type(link) == :volumerelative or String.ends_with?(link, "/") or
         Path.basename(link) in [".", ".."] do
      :error
    else
      absolute = if Path.type(link) == :absolute, do: link, else: Path.join(dir, link)
      {:ok, Path.expand(absolute)}
    end
  end

  # Check ancestors from the trusted root outward. Never follow a link to
  # inspect its target, including in a directory above an optional input.
  defp inside(root, root), do: :ok

  defp inside(root, path) do
    relative = Path.relative_to(path, root)
    parts = Path.split(relative)

    if Path.type(relative) == :relative and ".." not in parts do
      ancestors(root, parts)
    else
      {:error, :outside_workspace}
    end
  end

  # Split once per lookup. Always check each component again, even when
  # the preceding input was in the same directory.
  defp ancestors(_, []), do: :ok

  defp ancestors(dir, [part | rest]) do
    case link_info(dir) do
      {:ok, %{type: :directory}} -> ancestors(Path.join(dir, part), rest)
      {:ok, _} -> {:error, :outside_workspace}
      error -> error
    end
  end
end
