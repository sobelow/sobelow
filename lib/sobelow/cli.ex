defmodule Sobelow.CLI do
  @moduledoc false

  alias Sobelow.{Baseline, Report, Request, SafeWrite, ScanError, SkipFile}
  alias Sobelow.Parse.UncheckedTerms.Limits

  @doc """
  Route an isolated CLI action after validating write targets and explicit output options.
  """
  @spec run(map(), keyword(), Path.t(), {:ok, binary()} | {:error, atom()} | nil, Path.t() | nil) ::
          :ok | :unknown_rule | nil
  def run(settings, opts, conf_file, snapshot, explicit_out) do
    validate_actions!(opts)

    cond do
      opts[:save_config] ->
        # A saved selection must also be valid on the next invocation.
        Request.new!(request(settings, opts))

        if settings.out not in [nil, ""] do
          Sobelow.IO.warn("Pass --out on each scan. The output path will not be saved.")
        end

        Sobelow.save_config(conf_file, snapshot, %{settings | out: nil})

      opts[:all_details] ->
        Sobelow.all_details()

      settings.details ->
        details(settings)

      settings.version ->
        Sobelow.version()

      settings.clear_skip ->
        SkipFile.clear(settings.root)

      settings.out not in [nil, ""] and is_nil(explicit_out) ->
        raise ScanError,
              "The next engine requires an explicit --out. Pass --no-config to print to stdout."

      true ->
        scan(settings, opts)
    end
  end

  @doc "Print text or JSON rule documentation without starting a scan."
  @spec details(map()) :: :ok | :unknown_rule
  def details(%{details: name, format: format}) when format in ["json", "json-v2"] do
    case Sobelow.Registry.details(name) do
      nil ->
        IO.puts(Jason.encode!(%{schema_version: 1, ok: false, error: :unknown_rule}))
        :unknown_rule

      mod ->
        reply = %{
          schema_version: 1,
          ok: true,
          name: mod |> Module.split() |> tl() |> Enum.join("."),
          rule_id: if(mod in Sobelow.finding_modules(), do: mod.id()),
          details: IO.iodata_to_binary(mod.details())
        }

        IO.puts(Jason.encode!(reply))
    end
  end

  def details(settings), do: Sobelow.details(settings.details)

  defp validate_actions!(opts) do
    writes = [:mark_skip_all, :clear_skip, :save_config, :write_baseline, :diff]
    review = [:baseline_owner, :baseline_reason, :baseline_expires]

    cond do
      Enum.count(writes, &opts[&1]) > 1 ->
        raise ScanError,
              "Choose a single action to update config, edit skips, create a baseline or run a diff"

      (opts[:mark_skip_all] || opts[:clear_skip]) && (opts[:workspace] || opts[:baseline]) ->
        raise ScanError,
              "Edit .sobelow-skips one project at a time without --workspace or --baseline"

      is_nil(opts[:write_baseline]) and Keyword.take(opts, review) != [] ->
        raise ScanError, "Review options require --write-baseline"

      opts[:diff] && opts[:out] not in [nil, ""] ->
        raise ScanError, "Choose either --diff or --out"

      true ->
        :ok
    end
  end

  @doc false
  @spec request(map(), keyword()) :: Sobelow.Request.t()
  def request(settings, opts) do
    unknown = Enum.reject(settings.ignored, &Sobelow.Registry.lookup/1)

    if unknown != [] do
      raise ScanError, "Invalid --ignore module: #{Enum.join(unknown, ", ")}"
    end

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
      strict: settings.strict or settings.mark_skip_all,
      exit: settings.exit_on,
      threshold: settings.threshold,
      router: router(settings.router)
    }

    struct!(request, Keyword.take(opts, Limits.keys()))
  end

  @doc """
  Render one library scan, perform requested writes and halt the CLI on a nonzero decision.
  """
  @spec scan(map(), keyword()) :: nil
  def scan(settings, opts) do
    targets = validate_paths!(settings, opts)

    case Sobelow.scan(request(settings, opts)) do
      {:ok, report} ->
        reserve_settings!(report, targets)
        if opts[:write_baseline], do: create_baseline!(report, opts)
        render(report, settings, opts)

        if settings.mark_skip_all do
          if report.status == :complete do
            SkipFile.mark_all(settings.root, Report.visible(report), settings.legacy_skips)
          else
            IO.puts(:stderr, "A complete scan is required to update .sobelow-skips")
          end
        end

        if report.exit_status != 0, do: System.halt(report.exit_status)

      {:error, error} ->
        raise error
    end
  end

  defp router(":none"), do: :none
  defp router(""), do: nil
  defp router(path), do: path

  defp validate_paths!(settings, opts) do
    baseline = opts[:write_baseline] || opts[:baseline]
    path = if baseline, do: Path.expand(baseline, settings.root)
    out = if settings.out not in [nil, ""], do: settings.out

    cond do
      opts[:write_baseline] && opts[:baseline] ->
        raise ScanError, "Choose either --write-baseline or --baseline"

      opts[:write_baseline] == "" ->
        raise ScanError, "Expected a path for --write-baseline"

      path && out && SafeWrite.same_file?(path, out) ->
        raise ScanError, "A report and its baseline must have different paths"

      true ->
        Enum.reject([path, out], &is_nil/1)
    end
  end

  # Use the projects that were actually scanned, including umbrella children.
  # Check every destination before either the baseline or report is written.
  defp reserve_settings!(report, targets) do
    for target <- targets,
        project <- report.projects,
        name <- [".sobelow-conf", ".sobelow-skips"],
        SafeWrite.same_file?(Path.join([report.root, project.path, name]), target) do
      raise ScanError, "Reserve .sobelow-conf and .sobelow-skips for project settings and skips"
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

  defp render(report, settings, opts) do
    options = [verbose: settings.verbose, github_workspace: workspace()]
    output = Report.render(report, settings.format, options)

    if target = opts[:diff] do
      diff(target, if(output, do: output <> "\n", else: ""), settings.format)
    else
      write(settings.out, output)
    end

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

  defp write(path, output), do: SafeWrite.write!(path, output || "")

  # Launching Mix from an escript could load a different scanner or
  # execute a target's mix.exs. Compare the actual output of this scan.
  @doc """
  Compare stdout with a saved report, accepting JSON object key reordering and the
  missing final newline of GitHub and quiet files written with `--out`.
  """
  @spec diff(Path.t(), binary()) :: :ok | nil
  @spec diff(Path.t(), binary(), String.t() | nil) :: :ok | nil
  def diff(target, bytes, format \\ nil) do
    unless File.regular?(target),
      do: raise(ScanError, "Could not compare against #{target}. Expected a regular file.")

    unless same_report?(target, bytes, format), do: show_diff(target, bytes)
  end

  defp same_report?(target, bytes, format) when format in ["github", "quiet"] do
    case File.read(target) do
      {:ok, saved} -> bytes == saved or bytes == saved <> "\n"
      {:error, _} -> false
    end
  end

  defp same_report?(target, "{" <> _ = bytes, _) do
    with {:ok, previous} <- File.read(target),
         {:ok, report} <- Jason.decode(bytes) do
      Jason.decode(previous) === {:ok, report}
    else
      _ -> false
    end
  end

  defp same_report?(_, _, _), do: false

  defp show_diff(target, bytes) do
    dir =
      Path.join(
        System.tmp_dir!(),
        "sobelow-diff-" <> Base.encode16(:crypto.strong_rand_bytes(12))
      )

    File.mkdir!(dir)

    try do
      File.chmod!(dir, 0o700)
      path = Path.join(dir, "scan")
      File.write!(path, bytes, [:exclusive])

      case System.cmd("diff", ["--", path, Path.expand(target)], stderr_to_stdout: true) do
        {output, status} when status in [0, 1] -> IO.write(output)
        {_, status} -> raise ScanError, "Could not compare Sobelow output. diff exited #{status}."
      end
    after
      File.rm_rf(dir)
    end
  rescue
    error in [ErlangError, File.Error] ->
      reraise ScanError,
              [message: "Could not compare Sobelow output. #{Exception.message(error)}"],
              __STACKTRACE__
  end
end
