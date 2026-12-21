defmodule Sobelow.SkipFile do
  @moduledoc false
  @skips ".sobelow-skips"

  alias Sobelow.Finding
  alias Sobelow.FindingLog
  alias Sobelow.Fingerprint
  alias Sobelow.Scan.Inputs

  @doc "Remove a project's skip file under a write lock, accepting an already absent file."
  @spec clear(Path.t()) :: :ok
  def clear(project_root) do
    cfile = Path.join(project_root, @skips)

    Sobelow.SafeWrite.transaction!(cfile, fn ->
      case File.rm(cfile) do
        :ok ->
          :ok

        {:error, :enoent} ->
          :ok

        {:error, reason} ->
          raise Sobelow.ScanError, "Could not clear #{cfile}: #{:file.format_error(reason)}"
      end
    end)
  end

  @doc "Read both skip formats into a set and record a diagnostic if reading fails."
  @spec fingerprints(Path.t()) :: MapSet.t(String.t())
  def fingerprints(root) do
    path = Path.join(root, @skips)

    case read_skips(path) do
      {:ok, lines} ->
        MapSet.new(for line <- lines, key = entry_fingerprint(line), do: key)

      {:error, reason} ->
        Sobelow.Scan.warn(
          read_error(path, reason) <> "; continuing without saved skips.",
          :skip_file,
          path
        )

        MapSet.new()
    end
  end

  @doc "Populate the legacy fingerprint collector from this project's skips."
  @spec load(Path.t()) :: :ok
  def load(project_root) do
    cfile = Path.join(project_root, @skips)

    case read_skips(cfile) do
      {:ok, lines} ->
        Enum.each(lines, fn line ->
          if fingerprint = entry_fingerprint(line), do: Fingerprint.put_ignore(fingerprint)
        end)

      {:error, reason} ->
        IO.puts(:stderr, read_error(cfile, reason) <> "; continuing without saved skips.")
    end
  end

  @doc "Save newly observed fingerprints from the legacy collectors."
  @spec mark_all(Path.t()) :: :ok | nil
  def mark_all(project_root) do
    cfile = Path.join(project_root, @skips)

    case Fingerprint.new_skips() do
      [] ->
        nil

      new_fingerprints ->
        findings =
          FindingLog.log()
          |> Map.values()
          |> List.flatten()
          |> Map.new(fn {_details, finding, _} -> {finding.fingerprint, finding} end)

        skip_entries = Enum.map(new_fingerprints, &skip_entry(&1, Map.get(findings, &1)))
        write_skips(cfile, skip_entries, Sobelow.get_env(:legacy_skips))
    end
  end

  # The isolated engine already selected the visible findings and resolved
  # their relative paths. It has no process-global fingerprint collector.
  @doc "Persist visible findings once each, optionally preserving append-only skip files."
  @spec mark_all(Path.t(), [Sobelow.Finding.t()], boolean()) :: :ok
  def mark_all(_root, [], _append?), do: :ok

  def mark_all(root, findings, append?) do
    entries =
      findings
      |> Enum.uniq_by(& &1.fingerprint)
      |> Enum.map(&skip_entry(&1.fingerprint, &1))

    write_skips(Path.join(root, @skips), entries, append?)
  end

  defp skip_entry(fingerprint, %Finding{} = finding) do
    filename = finding.path || Sobelow.Scan.relative_filename(finding.filename)

    if String.contains?(filename, [",", "\n", "\r"]) do
      fingerprint
    else
      "#{finding.type},#{filename}:#{finding.vuln_line_no},#{fingerprint}"
    end
  end

  defp skip_entry(fingerprint, nil), do: fingerprint

  defp write_skips(cfile, entries, append?) do
    Sobelow.SafeWrite.transaction!(cfile, fn ->
      existing =
        case read_skips(cfile) do
          {:ok, lines} -> lines
          {:error, reason} -> raise Sobelow.ScanError, read_error(cfile, reason)
        end

      known = MapSet.new(existing, &entry_fingerprint/1)
      entries = Enum.reject(entries, &MapSet.member?(known, entry_fingerprint(&1)))

      cond do
        entries == [] -> :ok
        append? -> append_skips(cfile, entries)
        true -> rewrite_skips(cfile, existing, entries)
      end
    end)
  end

  # `--legacy-skips` preserves the historical append-only behaviour.
  defp append_skips(cfile, entries) do
    result =
      with {:ok, iofile} <- :file.open(cfile, [:append]) do
        try do
          :file.write(iofile, ["\n", entries |> sort_skips() |> Enum.join("\n")])
        after
          :file.close(iofile)
        end
      end

    case result do
      :ok ->
        :ok

      {:error, reason} ->
        raise Sobelow.ScanError, "Could not append #{cfile}: #{:file.format_error(reason)}"
    end
  end

  defp read_skips(cfile) do
    case Inputs.read_file(cfile) do
      {:ok, contents} ->
        {:ok, contents |> String.split("\n") |> Enum.map(&String.trim/1)}

      {:error, :enoent} ->
        {:ok, []}

      error ->
        error
    end
  end

  defp read_error(path, reason), do: "Could not read #{path}: #{:file.format_error(reason)}"

  # Merge before sorting so repeated scans keep the entire file ordered.
  defp rewrite_skips(cfile, existing, entries) do
    lines =
      (existing ++ entries)
      |> Enum.reject(&(&1 == ""))
      |> Enum.uniq()
      |> sort_skips()

    Sobelow.SafeWrite.write!(cfile, Enum.join(lines, "\n") <> "\n")
  end

  defp sort_skips(entries), do: Enum.sort_by(entries, &skip_sort_key/1)

  # Order locations numerically (line 2 before line 10). Preserve comments at
  # the top, old bare fingerprints afterward, and unknown entries at the end.
  defp skip_sort_key("#" <> _ = comment), do: {0, comment, "", 0, ""}

  defp skip_sort_key(entry) do
    case String.split(entry, ",") do
      [type, location, fingerprint] ->
        {file, line_no} = split_skip_location(location)
        {1, type, file, line_no, fingerprint}

      [fingerprint] ->
        {2, "", "", 0, fingerprint}

      _ ->
        {3, entry, "", 0, ""}
    end
  end

  defp split_skip_location(location) do
    segments = String.split(location, ":")

    case segments |> List.last() |> Integer.parse() do
      {line_no, ""} -> {segments |> Enum.drop(-1) |> Enum.join(":"), line_no}
      _ -> {location, 0}
    end
  end

  defp entry_fingerprint("#" <> _), do: nil

  defp entry_fingerprint(line) do
    case String.split(line, ",") do
      [fingerprint] when fingerprint != "" -> fingerprint
      [_type, _location, fingerprint] when fingerprint != "" -> fingerprint
      _ -> nil
    end
  end
end
