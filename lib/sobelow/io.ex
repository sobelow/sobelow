defmodule Sobelow.IO do
  @moduledoc """
  IO helpers. Mostly mirror Mix.Shell.IO, but Mix will not always be available
  to Sobelow.
  """
  # Project inputs can be links. Follow links to regular files while
  # keeping pipes and devices out of the synchronous read path.
  @doc false
  def read_file(path) do
    case File.stat(path) do
      {:ok, %{type: :regular}} -> File.read(path)
      {:ok, %{type: :directory}} -> {:error, :eisdir}
      {:ok, _} -> {:error, :einval}
      error -> error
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
