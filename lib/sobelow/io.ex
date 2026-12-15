defmodule Sobelow.IO do
  @moduledoc """
  IO helpers. Mostly mirror Mix.Shell.IO, but Mix will not always be available
  to Sobelow.
  """
  # Project inputs can be links. Follow links to regular files while
  # keeping pipes and devices out of the synchronous read path.
  @doc false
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
  def stat(path) do
    if Sobelow.Scan.incremental?() do
      with {:ok, info} <- :file.read_file_info(path, [:raw, time: :posix]) do
        {:ok, File.Stat.from_record(info)}
      end
    else
      File.stat(path)
    end
  end

  def error(message) do
    IO.puts(:stderr, IO.ANSI.format([:red, :bright, message]))
  end

  def warn(message) do
    IO.puts(:stderr, IO.ANSI.format([:yellow, message]))
  end

  def yes?(message) do
    answer = IO.gets(message <> " [Yn] ")
    is_binary(answer) and String.trim(answer) in ["", "y", "Y", "yes", "YES", "Yes"]
  end

  def info(message) do
    IO.puts(IO.ANSI.format(message))
  end
end
