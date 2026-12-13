defmodule Sobelow.CLI do
  @moduledoc false

  alias Sobelow.{Baseline, Report, Request, ScanError}

  def scan(settings, opts) do
    validate_baseline!(settings, opts)

    request = %Request{
      root: settings.root,
      baseline: opts[:baseline],
      workspace: Keyword.get(opts, :workspace, false),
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
        if opts[:write_baseline], do: create_baseline!(report, opts)
        render(report, settings)
        if report.exit_status != 0, do: System.halt(report.exit_status)

      {:error, error} ->
        raise error
    end
  end

  defp validate_baseline!(settings, opts) do
    path = opts[:write_baseline] || opts[:baseline]
    review = Keyword.take(opts, [:baseline_owner, :baseline_reason, :baseline_expires])

    cond do
      opts[:write_baseline] && opts[:baseline] ->
        raise ScanError, "Choose either --write-baseline or --baseline"

      opts[:write_baseline] == "" ->
        raise ScanError, "Expected a path for --write-baseline"

      is_nil(opts[:write_baseline]) and review != [] ->
        raise ScanError, "Review options require --write-baseline"

      path && settings.out not in [nil, ""] &&
          Path.expand(path, settings.root) == Path.expand(settings.out) ->
        raise ScanError, "A report and its baseline must have different paths"

      true ->
        :ok
    end
  end

  defp create_baseline!(report, opts) do
    path = Path.expand(opts[:write_baseline], report.root)

    case Baseline.export(report,
           owner: opts[:baseline_owner],
           reason: opts[:baseline_reason],
           expires: opts[:baseline_expires]
         ) do
      {:ok, bytes} ->
        case File.write(path, bytes <> "\n", [:exclusive]) do
          :ok ->
            :ok

          {:error, reason} ->
            raise ScanError, "Could not create #{path}: #{:file.format_error(reason)}"
        end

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
