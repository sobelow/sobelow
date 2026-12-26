defmodule Mix.Tasks.Sobelow do
  use Mix.Task

  alias Sobelow.Agent.CLI, as: AgentCLI
  alias Sobelow.Editor.Server
  alias Sobelow.Parse.UncheckedTerms.{Budgets, Limits}

  @moduledoc """
  Sobelow is a static analysis tool for discovering
  vulnerabilities in Phoenix applications.

  This tool should be run in the root of the project directory
  with the following command:

      mix sobelow

  For ElixirLS diagnostics on save, see `Mix.Tasks.Compile.Sobelow`.
  A standalone language server is available through the escript as
  `sobelow --lsp`.

  The escript also supports `sobelow --agent --root PATH` for a task
  runner and `sobelow --mcp --root PATH` for local read-only tools.
  Use `sobelow --mcp-config CLIENT --root PATH` to print a client
  configuration for `claude`, `codex`, `lmx` or `vscode`.
  See the agent integration guide for the stdio protocols.

  ## Command line options

  * `--engine` - Select the offline `next` analyzer (default) or `legacy`
  * `--workspace` - Scan conventional umbrella children and shared config once (next)
  * `--baseline PATH` - Read reviewed v2 suppressions relative to the project root (next)
  * `--write-baseline PATH` - Create a new v2 baseline from a complete next scan
  * `--baseline-owner`, `--baseline-reason` and optional `--baseline-expires YYYY-MM-DD`
    supply the review fields when creating a baseline
  * `--root -r` - Specify application root directory
  * `--verbose -v` - Show code snippets and available source-to-sink paths in text output
  * `--ignore -i` - Ignore modules
  * `--only` - Run only the given modules
  * `--ignore-files` - Ignore files
  * `--include-mix-tasks` - Scan files under `lib/mix/tasks`
  * `--include-scripts` - Scan `.exs` files and the `scripts/` and `priv/` directories
  * `--etf-depth`, `--etf-clauses`, `--etf-evaluations`, `--etf-branches` -
    Set per-entry budgets for the ETF project check (next, positive integers).
  * `--details -d` - Get details by check name, category or SBLW rule ID.
    Use `--format json` or `--format json-v2` for a machine-readable result.
  * `--all-details` - Get all module details
  * `--private` - Disable update checks on legacy. The default engine runs offline.
  * `--summary` - Print file scan counts on stderr
  * `--strict` - Return 2 for a partial scan after reporting available results
  * `--out PATH` - Write a report to an explicit path relative to the working directory
  * `--diff FILE` - Compare the current report with a saved report in the same format
  * `--mark-skip-all` - Mark displayed findings as skippable after a complete single-project scan
  * `--clear-skip` - Clear configuration added by `--mark-skip-all`
  * `--legacy-skips` - Append to `.sobelow-skips` instead of rewriting it sorted
  * `--skip` - Skip functions/Phoenix pipelines flagged with `#sobelow_skip` or tagged with `--mark-skip-all`
  * `--router` - Specify router location
  * `--no-router` - Scan a project that has no Phoenix router, suppressing the
  "cannot find the router" warning. Equivalent to `--router :none`
  * `--exit [low|medium|high]` - Return 1 for any unsuppressed finding at this level or higher.
    Bare `--exit` means `low`. Empty or failed scans on `next` return 2.
  * `--threshold` - Display findings at or above this level. On `next` this filter
    does not affect the `--exit` decision.
  * `--format` - Specify findings output format (`txt`, `json`, `sarif`, `github`,
  `quiet`, `compact`, `flycheck`, or `json-v2` with the next engine)
  * `--quiet` - Return no output if there are no findings
  * `--compact` - Minimal, single-line findings
  * `--save-config` - Generates a configuration file based on command line options
  * `--[no-]config` - Run Sobelow with or without the configuration file.
  * `--version` - Output current version of Sobelow

  ## Ignoring modules

  If specific modules, or classes of modules are not relevant
  to the scan, it is possible to ignore them with a
  comma-separated list.

      mix sobelow -i XSS.Raw,Traversal

  ## Running selected modules

  To run only some modules, pass them as a comma-separated list. A category
  runs all of its checks; `--ignore` still applies on top.

      mix sobelow --only XSS.Raw,SQL

  ## Supported modules

  #{Enum.map_join(Sobelow.Registry.names(), "\n", &("* " <> &1))}

  """
  @switches [
    engine: :string,
    workspace: :boolean,
    baseline: :string,
    write_baseline: :string,
    baseline_owner: :string,
    baseline_reason: :string,
    baseline_expires: :string,
    verbose: :boolean,
    with_code: :boolean,
    root: :string,
    ignore: :string,
    only: :string,
    ignore_files: :string,
    include_mix_tasks: :boolean,
    include_scripts: :boolean,
    details: :string,
    all_details: :boolean,
    private: :boolean,
    strict: :boolean,
    summary: :boolean,
    diff: :string,
    skip: :boolean,
    mark_skip_all: :boolean,
    clear_skip: :boolean,
    legacy_skips: :boolean,
    router: :string,
    no_router: :boolean,
    exit: :string,
    format: :string,
    config: :boolean,
    save_config: :boolean,
    quiet: :boolean,
    compact: :boolean,
    flycheck: :boolean,
    out: :string,
    threshold: :string,
    version: :boolean
  ]

  @booleans for {key, :boolean} <- @switches, do: key
  @aliases [v: :verbose, r: :root, i: :ignore, d: :details, f: :format]

  # `.sobelow-conf` can configure a scan, but it cannot select an action that
  # replaces the scan or mutates its baseline. For example, a checked-in
  # `version: true` would exit 0 without scanning, and `mark_skip_all: true`
  # would change the baseline without an explicit CLI request.
  @review_options [
    :workspace,
    :baseline,
    :write_baseline,
    :baseline_owner,
    :baseline_reason,
    :baseline_expires
  ]
  @next_options @review_options ++ Budgets.keys()
  @cli_only_actions @next_options ++
                      [
                        :engine,
                        :version,
                        :details,
                        :all_details,
                        :save_config,
                        :diff,
                        :clear_skip,
                        :mark_skip_all
                      ]

  # Only an escript owns its stdio and VM. Keep this mode separate from
  # option parsing, project configuration and the ordinary scan lifecycle.
  @doc """
  Dispatch escript arguments, including editor and agent modes that own the stdio connection.
  """
  @spec main([String.t()]) :: :ok | nil
  def main(["--lsp"]) do
    prepare_stdio()
    System.halt(Server.run(:user, :user))
  end

  def main(["--mcp-config" | argv]) do
    prepare_stdio()
    binary = :escript.script_name() |> List.to_string()

    case AgentCLI.config(binary, argv) do
      {:ok, text} ->
        IO.binwrite(:user, text)

      :error ->
        IO.puts(:stderr, ~s({"ok":false,"error":"invalid_mcp_config","schema_version":1}))
        System.halt(2)
    end
  end

  def main([mode | argv]) when mode in ["--agent", "--mcp"] do
    prepare_stdio()
    System.halt(AgentCLI.run(mode, argv, :user, :user))
  end

  def main(argv) do
    case dispatch(argv) do
      :unknown_rule -> System.halt(1)
      result -> result
    end
  end

  defp prepare_stdio do
    :code.del_path(~c".")
    :ok = :io.setopts(:user, binary: true, encoding: :latin1)
    Process.group_leader(self(), Process.whereis(:standard_error))
    :logger.remove_handler(:default)
  end

  @doc """
  Merge command-line options with project settings and dispatch the selected scanner or
  action.
  """
  @spec run([String.t()]) :: :ok | nil
  def run(argv) do
    # Mix ignores a task's return value. Request a nonzero exit without
    # adding a Mix exception or an ANSI prefix to a JSON response.
    case dispatch(argv) do
      :unknown_rule -> exit({:shutdown, 1})
      result -> result
    end
  end

  defp dispatch(argv) do
    {opts, args, invalid} =
      OptionParser.parse(argv, aliases: @aliases, strict: @switches ++ Limits.switches())

    # A bare `--exit` has always meant `--exit low`. OptionParser reports a
    # missing string value as invalid, so retain that one legacy spelling.
    {bare_exit, invalid} = Enum.split_with(invalid, &(&1 == {"--exit", nil}))

    if args != [] or invalid != [] do
      fail("Invalid Sobelow arguments: #{inspect(args ++ invalid)}")
    end

    explicit_out = Keyword.get(opts, :out)
    root = Keyword.get(opts, :root, ".")
    if root == "", do: fail("Expected a nonempty --root")
    config = Keyword.get(opts, :config, true)
    conf_file = root <> "/.sobelow-conf"
    save_config = Keyword.get(opts, :save_config)
    snapshot = if config || save_config, do: read_config_snapshot(conf_file)

    opts =
      if is_nil(Keyword.get(opts, :exit)) && bare_exit != [] do
        [{:exit, "low"} | opts]
      else
        opts
      end

    opts =
      if config && match?({:ok, _}, snapshot) do
        {:ok, contents} = snapshot
        merge_settings(config_settings(conf_file, contents), opts)
      else
        opts
      end

    validate_scan_options!(opts)

    settings = get_opts(opts, root)
    engine = opts |> Keyword.get(:engine, "next") |> String.downcase()

    if engine == "next" do
      Sobelow.CLI.run(settings, opts, conf_file, snapshot, explicit_out)
    else
      if legacy_v2_scan?(settings, opts) or Keyword.take(opts, @next_options) != [] do
        fail("Use --engine next for workspaces, v2 reporting and baselines, or ETF budgets.")
      end

      Sobelow.Scan.exclusive(fn ->
        legacy(settings, opts, argv, conf_file, snapshot, explicit_out)
      end)
    end
  rescue
    error in Sobelow.ScanError -> fail(Exception.message(error))
  end

  # Rule documentation has its own schema and does not start a scan.
  defp legacy_v2_scan?(%{format: "json-v2", details: name}, opts),
    do: is_nil(name) or Enum.any?([:save_config, :diff, :all_details], &opts[&1])

  defp legacy_v2_scan?(_, _), do: false

  defp legacy(settings, opts, argv, conf_file, snapshot, explicit_out) do
    Enum.each(settings, fn {key, value} -> set_env(key, value) end)

    if function_exported?(Mix, :ensure_application!, 1) do
      # Older Mix releases do not export this function. Keep the call
      # dynamic as well as guarded so compiling a downstream check is clean.
      Enum.each([:ssl, :inets], &apply(Mix, :ensure_application!, [&1]))
    end

    cond do
      opts[:diff] ->
        # coveralls-ignore-start
        # Developer-only comparison launches separate, uninstrumented Mix runs.
        run_diff(argv)

      # coveralls-ignore-stop

      opts[:save_config] ->
        Sobelow.CLI.save_config(settings, conf_file, snapshot)

      opts[:all_details] ->
        Sobelow.all_details()

      !is_nil(settings.details) ->
        Sobelow.CLI.details(settings)

      settings.version ->
        Sobelow.version()

      true ->
        unless settings.clear_skip,
          do: Sobelow.ReportOutput.require_explicit!(settings.out, explicit_out)

        Sobelow.run()
    end
  end

  @spec fail(String.t()) :: no_return()
  defp fail(message) do
    if Code.ensure_loaded?(Mix) do
      Mix.raise(message)
    else
      IO.puts(:stderr, message)
      System.halt(1)
    end
  end

  defp merge_settings(config, cli) do
    aliases = [
      [:format, :quiet, :compact, :flycheck],
      [:router, :no_router],
      [:verbose, :with_code]
    ]

    config =
      Enum.reduce(aliases, config, fn group, settings ->
        if Enum.any?(group, &Keyword.has_key?(cli, &1)),
          do: Keyword.drop(settings, group),
          else: settings
      end)

    Keyword.merge(config, cli)
  end

  defp validate_scan_options!(opts) do
    # CLI values have been checked by OptionParser. A quoted config can also
    # contain AST nodes. Validate the merged values before expanding paths.
    for {key, value} <- opts, not valid_setting?(key, value) do
      fail("Invalid value for --#{String.replace(to_string(key), "_", "-")} in scan settings.")
    end

    if opts[:diff] && opts[:out] not in [nil, ""] do
      fail("Choose either --diff or --out")
    end

    validate_choice!(opts, :engine, [], ["legacy", "next"])
    validate_choice!(opts, :exit, [false, nil, :low, :medium, :high], ["low", "medium", "high"])
    validate_choice!(opts, :threshold, [:low, :medium, :high], ["low", "medium", "high"])

    validate_choice!(opts, :format, [], [
      "txt",
      "json",
      "json-v2",
      "sarif",
      "compact",
      "flycheck",
      "quiet",
      "github"
    ])
  end

  defp valid_setting?(key, value) when key in @booleans, do: is_boolean(value)
  defp valid_setting?(:router, value), do: value in [nil, :none] or is_binary(value)
  defp valid_setting?(:out, value), do: is_nil(value) or is_binary(value)

  defp valid_setting?(key, value) when key in [:ignore, :only, :ignore_files],
    do: is_binary(value) or (is_list(value) and Enum.all?(value, &is_binary/1))

  defp valid_setting?(_, _), do: true

  defp validate_choice!(opts, key, atoms, strings) do
    if Keyword.has_key?(opts, key) do
      value = Keyword.fetch!(opts, key)

      valid? =
        value in atoms or
          (is_binary(value) and String.downcase(value) in strings)

      unless valid? do
        fail("Invalid --#{key}: #{inspect(value)}. Expected #{Enum.join(strings, ", ")}.")
      end
    end
  end

  # This diff check is strictly used for testing/debugging and
  # isn't meant for general use.
  #
  # Useful for comparing the output of two different runs of Sobelow
  # coveralls-ignore-start
  # Developer-only external comparison, outside the instrumented scan pipeline.
  @doc """
  Run the legacy comparison in a child Mix process and display differences against the target.
  """
  @spec run_diff([String.t()]) :: :ok | nil
  def run_diff(argv) do
    {target, args} = diff_args(argv)

    case System.cmd("mix", ["sobelow" | args]) do
      {output, 0} -> Sobelow.CLI.diff(target, output, Sobelow.output_format())
      {_, status} -> fail("Could not compare Sobelow output: scan exited #{status}.")
    end
  end

  # coveralls-ignore-stop

  @doc false
  @spec diff_args([String.t()]) :: {Path.t() | nil, [String.t()]}
  def diff_args(argv), do: diff_args(argv, nil, [])

  # Dispatch already validated argv. A separated option value cannot start with
  # `-`; an attached value (e.g. --out=--diff=file) remains one untouched token.
  defp diff_args(["--diff", target | rest], _previous, acc), do: diff_args(rest, target, acc)
  defp diff_args(["--diff=" <> target | rest], _previous, acc), do: diff_args(rest, target, acc)
  defp diff_args(["--" | _] = rest, target, acc), do: {target, Enum.reverse(acc, rest)}
  defp diff_args([arg | rest], target, acc), do: diff_args(rest, target, [arg | acc])
  defp diff_args([], target, acc), do: {target, Enum.reverse(acc)}

  @doc "Store a legacy scanner setting in the Sobelow application environment."
  @spec set_env(atom(), term()) :: :ok
  def set_env(key, value) do
    Application.put_env(:sobelow, key, value)
  end

  @doc false
  @spec read_config_file(Path.t()) :: {:ok, keyword()} | {:error, String.t()}
  def read_config_file(conf_file) do
    case Sobelow.IO.read_file(conf_file) do
      {:ok, contents} -> parse_config_file(conf_file, contents)
      {:error, _} -> {:error, config_file_error(conf_file)}
    end
  end

  defp parse_config_file(conf_file, contents) do
    with true <- String.valid?(contents),
         {:ok, opts} <- Code.string_to_quoted(contents),
         {:ok, opts} <- validate_config(opts) do
      {:ok, opts}
    else
      _ -> {:error, config_file_error(conf_file)}
    end
  end

  # An empty (or comment-only) config file is a benign state — `touch
  # .sobelow-conf`, a truncated write — and parses to an empty block rather than
  # to a keyword list. Since v0.14.1 reads the file automatically, treating that
  # as fatal would break scans over a file that asks for nothing. Contents we
  # cannot make sense of are still an error, so a scan never silently runs with
  # configuration the user believed was applied.
  defp validate_config({:__block__, _, []}), do: {:ok, []}

  defp validate_config(opts) do
    if Keyword.keyword?(opts), do: {:ok, opts}, else: :error
  end

  @doc false
  # The settings from `.sobelow-conf`, with any command-line action dropped.
  #
  # A value that would not have changed anything is dropped in silence: every
  # release up to v0.14.1 wrote `version: false` into the file that
  # `--save-config` generated, so warning about it would fire for a great many
  # existing projects that have nothing wrong with them.
  @spec config_settings(Path.t()) :: keyword()
  def config_settings(conf_file) do
    case read_config_snapshot(conf_file) do
      {:ok, contents} -> config_settings(conf_file, contents)
      {:error, :enoent} -> fail(config_file_error(conf_file))
    end
  end

  defp config_settings(conf_file, contents) do
    conf_file
    |> parse_config_file(contents)
    |> load_config_file()
    |> Enum.reject(fn {key, value} ->
      if key in @cli_only_actions do
        if value, do: warn_ignored_action(conf_file, key)
        true
      else
        false
      end
    end)
  end

  defp warn_ignored_action(conf_file, key) do
    Sobelow.IO.warn("""
    Ignoring `#{key}` in #{conf_file}.

    Pass `--#{String.replace(to_string(key), "_", "-")}` on the command line \
    when you want it. Remove the setting from the configuration file.
    """)
  end

  defp load_config_file({:ok, opts}), do: opts
  defp load_config_file({:error, message}), do: fail(message)

  defp read_config_snapshot(conf_file) do
    case Sobelow.IO.read_file(conf_file) do
      {:error, :enoent} = absent -> absent
      {:ok, _} = existing -> existing
      {:error, _} -> fail(config_file_error(conf_file))
    end
  end

  defp config_file_error(conf_file) do
    """
    Could not read #{conf_file}.

    The configuration file must contain a single keyword list, for example:

        [exit: :low, format: "txt", ignore: ["XSS.Raw"], verbose: false]

    Regenerate it with `mix sobelow --save-config`, or pass `--no-config` to
    ignore it for this run.
    """
  end

  defp get_opts(opts, root) do
    if opts[:with_code] do
      Sobelow.IO.warn("WARNING: --with-code is deprecated, please use --verbose instead.\n")
    end

    verbose = opts[:with_code] || Keyword.get(opts, :verbose, false)
    details = Keyword.get(opts, :details, nil)
    private = Keyword.get(opts, :private, false)
    strict = Keyword.get(opts, :strict, false)
    skip = Keyword.get(opts, :skip, false)
    mark_skip_all = Keyword.get(opts, :mark_skip_all, false)
    clear_skip = Keyword.get(opts, :clear_skip, false)
    # `--no-router` is the discoverable spelling of `--router :none`. Normalising
    # it here keeps `:router` the single source of truth, so `--save-config`
    # records it and a `.sobelow-conf` can express it too.
    router =
      if Keyword.get(opts, :no_router, false),
        do: :none,
        else: Keyword.get(opts, :router)

    out = Keyword.get(opts, :out)
    version = Keyword.get(opts, :version, false)

    exit_on =
      Keyword.get(opts, :exit, "None")
      |> to_string()
      |> String.downcase()
      |> case do
        "high" -> :high
        "medium" -> :medium
        "low" -> :low
        _ -> false
      end

    format =
      cond do
        Keyword.get(opts, :quiet) -> "quiet"
        Keyword.get(opts, :compact) -> "compact"
        Keyword.get(opts, :flycheck) -> "flycheck"
        true -> Keyword.get(opts, :format, "txt") |> String.downcase()
      end

    format = out_format(out, format)

    ignored =
      case Keyword.get(opts, :ignore, []) do
        ignore_str when is_binary(ignore_str) -> String.split(ignore_str, ",", trim: true)
        ignore -> ignore
      end

    only =
      case Keyword.get(opts, :only, []) do
        only_str when is_binary(only_str) -> String.split(only_str, ",", trim: true)
        only -> only
      end

    validate_only!(only)

    ignored_files =
      case Keyword.get(opts, :ignore_files, []) do
        ignore_files when is_list(ignore_files) ->
          Enum.map(ignore_files, &Path.expand(&1, root))

        ignore_files_str when is_binary(ignore_files_str) ->
          for i <- String.split(ignore_files_str, ",", trim: true), do: Path.expand(i, root)
      end

    threshold =
      Keyword.get(opts, :threshold, "low")
      |> to_string()
      |> String.downcase()
      |> case do
        "high" -> :high
        "medium" -> :medium
        _ -> :low
      end

    %{
      root: root,
      verbose: verbose,
      details: details,
      private: private,
      strict: strict,
      summary: Keyword.get(opts, :summary, false),
      skip: skip,
      mark_skip_all: mark_skip_all,
      clear_skip: clear_skip,
      legacy_skips: Keyword.get(opts, :legacy_skips, false),
      router: router,
      exit_on: exit_on,
      format: format,
      ignored: ignored,
      only: only,
      ignored_files: ignored_files,
      include_mix_tasks: Keyword.get(opts, :include_mix_tasks, false),
      include_scripts: Keyword.get(opts, :include_scripts, false),
      out: out,
      threshold: threshold,
      version: version
    }
  end

  # Both engines require an active allow-list. The default also validates
  # ignored names, including historical aliases, when building its request.
  defp validate_only!(only) do
    case Enum.reject(only, &Sobelow.Registry.active?/1) do
      [] -> :ok
      unknown -> fail("Invalid --only module: #{Enum.join(unknown, ", ")}")
    end
  end

  # Future updates will include format hinting based on the outfile name. Additional output
  # formats will also be added.
  defp out_format(nil, format), do: format
  defp out_format("", format), do: format

  defp out_format(_out, format) do
    if format in ["json", "json-v2", "quiet", "sarif", "github"] do
      format
    else
      "json"
    end
  end
end
