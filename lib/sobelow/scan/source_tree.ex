defmodule Sobelow.Scan.SourceTree do
  @moduledoc false

  alias Sobelow.Scan

  # A recursive glob silently drops directories it cannot enumerate. Walk
  # once for both file types and retain the failure alongside readable inputs.
  def list(root, options \\ []) do
    plan = %{
      templates: Keyword.get(options, :templates, true),
      scripts: Sobelow.get_env(:include_scripts),
      tasks: Sobelow.get_env(:include_mix_tasks)
    }

    case File.stat(root) do
      {:ok, %{type: :directory} = stat} ->
        root
        |> directory(stat, MapSet.new(), plan)
        |> Enum.sort()
        |> Enum.split_with(&String.ends_with?(&1, [".ex", ".exs"]))

      {:error, :enoent} ->
        unless options[:optional], do: Scan.warn("Source directory not found: #{root}")
        {[], []}

      other ->
        failure(root, other)
        {[], []}
    end
  end

  # Preserve intentionally linked sources under their original paths. A
  # directory can occur in separate branches, never in its own ancestry.
  defp directory(path, stat, ancestors, plan) do
    key = {stat.major_device, stat.minor_device, stat.inode}

    if stat.inode != 0 and MapSet.member?(ancestors, key) do
      failure(path, {:error, :eloop})
    else
      case File.ls(path) do
        {:ok, names} ->
          next = MapSet.put(ancestors, key)
          Enum.flat_map(names, &entry(&1, path, next, plan))

        error ->
          failure(path, error)
      end
    end
  end

  defp entry("." <> _, _, _, _), do: []

  defp entry(name, parent, ancestors, plan) do
    path = Path.join(parent, name)

    case File.stat(path) do
      {:ok, %{type: :directory} = stat} ->
        if !plan.tasks and name == "tasks" and Path.basename(parent) == "mix",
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
