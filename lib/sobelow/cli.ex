defmodule Sobelow.CLI do
  @moduledoc false

  alias Sobelow.{Report, Request, ScanError}

  def scan(settings) do
    request = %Request{
      root: settings.root,
      only: settings.only,
      ignore: settings.ignored,
      ignore_files: settings.ignored_files,
      skip: settings.skip,
      include_scripts: settings.include_scripts,
      include_mix_tasks: settings.include_mix_tasks,
      strict: settings.strict,
      exit: settings.exit_on,
      threshold: settings.threshold,
      router: if(settings.router == ":none", do: :none, else: settings.router)
    }

    case Sobelow.scan(request) do
      {:ok, report} ->
        render(report, settings)
        if report.exit_status != 0, do: System.halt(report.exit_status)

      {:error, error} ->
        raise error
    end
  end

  defp render(report, settings) do
    options = [verbose: settings.verbose, github_workspace: workspace()]
    output = Report.render(report, settings.format, options)
    write(settings.out, output)

    for diagnostic <- report.diagnostics do
      IO.puts(:stderr, diagnostic.message)
    end

    if report.status != :complete or settings.summary do
      counts =
        [:discovered, :scanned, :ignored, :unreadable, :unparseable, :pending, :unselected]
        |> Enum.map_join(", ", &"#{&1}: #{report.counts[&1]}")

      IO.puts(:stderr, "Scan summary (#{report.status}): " <> counts)
    end
  end

  defp workspace do
    case System.get_env("GITHUB_WORKSPACE") do
      empty when empty in ["", nil] -> File.cwd!()
      path -> path
    end
  end

  defp write(path, output) when path in [nil, ""] do
    if output, do: IO.puts(output)
  end

  defp write(path, output) do
    case File.write(path, output || "") do
      :ok ->
        :ok

      {:error, reason} ->
        raise ScanError, "Could not write #{path}: #{:file.format_error(reason)}"
    end
  end
end
