defmodule Sobelow.Scan.SourceTree do
  @moduledoc false

  alias Sobelow.Scan
  alias Sobelow.Scan.Inputs

  # A recursive glob silently drops directories it cannot enumerate. Walk
  # once for both file types and retain the failure alongside readable inputs.
  @doc """
  Walk once and return sorted source and template paths, tracking unreadable and cyclic
  entries.
  """
  @spec list(Path.t(), keyword()) :: {[Path.t()], [Path.t()]}
  def list(root, options \\ []) do
    plan = %{
      templates: Keyword.get(options, :templates, true),
      scripts: Sobelow.get_env(:include_scripts),
      tasks: Sobelow.get_env(:include_mix_tasks)
    }

    case Inputs.stat(root) do
      {:ok, %{type: :directory} = stat} ->
        root
        |> directory(stat, %{}, plan)
        |> Enum.sort()
        |> Enum.split_with(&String.ends_with?(&1, [".ex", ".exs"]))

      {:error, :enoent} = missing ->
        if Inputs.lstat(root) == missing do
          unless options[:optional], do: Scan.warn("Source directory not found: #{root}")
        else
          failure(root, missing)
        end

        {[], []}

      other ->
        failure(root, other)
        {[], []}
    end
  end

  @typep ancestors :: %{optional({integer(), integer(), integer()}) => true}

  # Preserve intentionally linked sources under their original paths. A
  # directory can occur in separate branches, never in its own ancestry.
  @spec directory(Path.t(), File.Stat.t(), ancestors(), map()) :: [Path.t()]
  defp directory(path, stat, ancestors, plan) do
    key = {stat.major_device, stat.minor_device, stat.inode}

    if stat.inode != 0 and Map.has_key?(ancestors, key) do
      failure(path, {:error, :eloop})
    else
      case Inputs.ls(path) do
        {:ok, names} ->
          next = Map.put(ancestors, key, true)
          entries(names, path, next, plan)

        error ->
          failure(path, error)
      end
    end
  end

  # Parallelize only the metadata reads in a large directory. Recursion,
  # cycle detection and diagnostics stay on the coordinator in input order.
  @spec entries([String.t()], Path.t(), ancestors(), map()) :: [Path.t()]
  defp entries(names, parent, ancestors, plan) do
    names = Enum.reject(names, &String.starts_with?(&1, "."))

    if length(names) >= 16 and (Scan.incremental?() or not is_nil(Inputs.observer())) do
      names
      |> Scan.map(&describe(&1, parent, plan))
      |> Enum.flat_map(&entry(&1, ancestors, plan))
    else
      Enum.flat_map(names, &entry(describe(&1, parent, plan), ancestors, plan))
    end
  end

  defp describe(name, parent, plan) do
    path = Path.join(parent, name)
    {name, path, Inputs.entry(path, selected?(name, plan))}
  end

  @spec entry({String.t(), Path.t(), {:ok, File.Stat.t()} | {:error, atom()}}, ancestors(), map()) ::
          [Path.t()]
  defp entry({name, path, info}, ancestors, plan) do
    case info do
      {:ok, %{type: :directory} = stat} ->
        if !plan.tasks and name == "tasks" and Path.basename(Path.dirname(path)) == "mix",
          do: [],
          else: directory(path, stat, ancestors, plan)

      {:ok, %{type: :regular}} ->
        if selected?(name, plan), do: [path], else: []

      {:error, :enoent} = error ->
        if selected?(name, plan), do: failure(path, error), else: []

      {:error, _} = error ->
        failure(path, error)

      special ->
        if selected?(name, plan), do: failure(path, special), else: []
    end
  end

  defp selected?(name, plan) do
    String.ends_with?(name, ".ex") or
      (plan.scripts == true and String.ends_with?(name, ".exs")) or
      (plan.templates and String.ends_with?(name, [".html.eex", ".html.heex"]))
  end

  defp failure(path, error) do
    reason =
      case error do
        {:error, code} -> :file.format_error(code)
        _ -> "expected a regular file or directory"
      end

    ignored? = Scan.ignored_file?(path, Sobelow.get_env(:ignored_files) || [])
    message = "Could not read #{path}: #{reason}"
    Scan.discover([path], fn _ -> ignored? end)
    Scan.record(path, :unreadable, message)
    unless Scan.next?() or ignored?, do: Scan.warn(message)
    []
  end
end
