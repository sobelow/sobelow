defmodule Sobelow.IO do
  @moduledoc """
  IO helpers. Mostly mirror Mix.Shell.IO, but Mix will not always be available
  to Sobelow.
  """
  alias Sobelow.Scan.Inputs

  # Project inputs can be links. Follow links to regular files while
  # keeping pipes and devices out of the synchronous read path.
  @doc false
  @spec read_file(Path.t()) :: {:ok, binary()} | {:error, File.posix()}
  def read_file(path) do
    case stat(path) do
      {:ok, %{type: :regular}} -> File.read(path)
      {:ok, %{type: :directory}} -> {:error, :eisdir}
      {:ok, _} -> {:error, :einval}
      error -> error
    end
  end

  # Incremental scans read a local project on each edit. Query file types
  # directly so parallel workers do not queue behind one file server.
  # Recheck the type at read time even after discovery.
  @doc false
  @spec stat(Path.t()) :: {:ok, File.Stat.t()} | {:error, File.posix()}
  def stat(path) do
    if Sobelow.Scan.incremental?() do
      with {:ok, info} <- :file.read_file_info(path, [:raw, time: :posix]) do
        {:ok, File.Stat.from_record(info)}
      end
    else
      File.stat(path)
    end
  end

  # Erlang reports inode 0 for every file on Windows. A resolved path still
  # identifies links, but not hard links. Ignore case, as Windows does.
  @doc "Identify a file or directory independently of the links in its path."
  @spec identity(Path.t(), File.Stat.t()) :: tuple() | String.t()
  def identity(path, %{inode: 0}) do
    path = Path.expand(path)

    # Verification already rejects linked directories. Do not inspect links
    # above its workspace or follow a second path outside the observer.
    resolved = if Inputs.observer(), do: path, else: resolve(path, 40)
    if match?({:win32, _}, :os.type()), do: String.downcase(resolved), else: resolved
  end

  def identity(_path, stat), do: {stat.major_device, stat.minor_device, stat.inode}

  # A target can name another link, including in one of its parent directories.
  # Bound the walk in case links change after the successful stat.
  defp resolve(path, 0), do: path

  defp resolve(path, remaining) do
    [root | parts] = Path.split(path)
    resolve(root, parts, remaining)
  end

  defp resolve(parent, [], _remaining), do: parent

  defp resolve(parent, [part | rest], remaining) do
    path = Path.join(parent, part)

    case File.read_link(path) do
      {:ok, target} -> resolve(Path.join([Path.expand(target, parent) | rest]), remaining - 1)
      _ -> resolve(path, rest, remaining)
    end
  end

  @doc "Print an error on standard error in both Mix and escript sessions."
  @spec error(IO.ANSI.ansidata()) :: :ok
  def error(message) do
    IO.puts(:stderr, IO.ANSI.format([:red, :bright, message]))
  end

  @doc "Write a warning to standard error so machine-readable output stays separate."
  @spec warn(IO.ANSI.ansidata()) :: :ok
  def warn(message) do
    IO.puts(:stderr, IO.ANSI.format([:yellow, message]))
  end

  @doc "Prompt for confirmation, accepting an empty line as yes and treating EOF as no."
  @spec yes?(String.t()) :: boolean()
  def yes?(message) do
    answer = IO.gets(message <> " [Yn] ")
    is_binary(answer) and String.trim(answer) in ["", "y", "Y", "yes", "YES", "Yes"]
  end

  @doc "Print an ANSI-aware message to standard output."
  @spec info(IO.ANSI.ansidata()) :: :ok
  def info(message) do
    IO.puts(IO.ANSI.format(message))
  end
end
