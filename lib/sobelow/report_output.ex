defmodule Sobelow.ReportOutput do
  @moduledoc false

  alias Sobelow.{SafeWrite, ScanError}

  @doc "Keep a project configuration file from choosing a report destination."
  @spec require_explicit!(Path.t() | nil, Path.t() | nil) :: :ok
  def require_explicit!(out, nil) when out not in [nil, ""] do
    raise ScanError,
          "Report files require an explicit --out. Pass --no-config to print to stdout."
  end

  def require_explicit!(_, _), do: :ok

  @doc "Check the report and baseline against each other and every scanned project."
  @spec validate!(Path.t() | nil, Path.t() | nil, [Path.t()]) :: :ok
  def validate!(out, baseline, roots) do
    if out not in [nil, ""] and not is_nil(baseline) and SafeWrite.same_file?(baseline, out) do
      raise ScanError, "A report and its baseline must have different paths"
    end

    for target <- [out, baseline],
        target not in [nil, ""],
        root <- roots,
        name <- [".sobelow-conf", ".sobelow-skips"],
        SafeWrite.same_file?(Path.join(root, name), target) do
      raise ScanError, "Reserve .sobelow-conf and .sobelow-skips for project settings and skips"
    end

    if out not in [nil, ""], do: check_links!(out)
    :ok
  end

  # Windows exposes the link count but reports inode zero. Two independent
  # paths cannot establish that a multiply linked file is safe to replace.
  # Follow symlinks here, just as SafeWrite does when replacing the target.
  defp check_links!(out) do
    case File.stat(out) do
      {:ok, %{type: :regular, inode: 0, links: count}} when count > 1 ->
        raise ScanError,
              "Cannot verify the identity of #{out} because it has multiple hard links. " <>
                "Choose a new --out path."

      {:error, reason} when reason != :enoent ->
        raise ScanError, "Could not write #{out}: #{:file.format_error(reason)}"

      _ ->
        :ok
    end
  end

  @doc "Validate the destination immediately before replacing a report file."
  @spec write!(Path.t(), iodata(), [Path.t()], Path.t() | nil) :: :ok
  def write!(out, contents, roots, baseline \\ nil) do
    validate!(out, baseline, roots)
    SafeWrite.write!(out, contents)
  end
end
