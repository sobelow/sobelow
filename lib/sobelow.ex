defmodule Sobelow do
  @moduledoc """
  Sobelow is a static analysis tool for discovering
  vulnerabilities in Phoenix applications.
  """
  @v Mix.Project.config()[:version]
  @submodules Sobelow.Registry.categories()

  alias Sobelow.Finding
  alias Sobelow.FindingLog
  alias Sobelow.Fingerprint
  alias Sobelow.IO, as: MixIO

  @doc """
  Scan a project locally using the isolated engine. Returns a report with
  diagnostics, suppression decisions and CI status. Invalid requests return
  `{:error, %Sobelow.ScanError{}}`. No CLI state is read or updated.

      {:ok, report} = Sobelow.scan(root: ".", only: ["Traversal"], exit: :high)
      Sobelow.Report.visible(report)

  For a long-lived caller, see `Sobelow.Incremental` for dependency-aware
  reuse, memory budgets and deadlines.

      {:ok, first} = Sobelow.scan(root: ".", incremental: true)
      Sobelow.scan(root: ".", incremental: first.incremental || true)
  """
  @spec scan(Sobelow.Request.t() | keyword()) ::
          {:ok, Sobelow.Report.t()} | {:error, Sobelow.ScanError.t()}
  defdelegate scan(request), to: Sobelow.Engine

  @doc """
  Discard a scan started by the caller with `Task.async(fn -> Sobelow.scan(opts) end)`.
  Call this from the task owner before awaiting it. Even if the scan just
  finished, the result is discarded and the caller receives a cancellation.
  """
  @spec cancel(Task.t()) :: {:error, Sobelow.ScanError.t()}
  defdelegate cancel(task), to: Sobelow.Engine

  @doc """
  Run the legacy CLI scanner with application settings and named collectors. Library callers
  should use `scan/1`.
  """
  @spec run() :: :ok | nil
  def run do
    Sobelow.Scanner.run(@submodules, @v)
  end

  # The legacy scanner returns normally when a configured threshold is not met.
  @doc false
  @spec exit_status(atom(), %{
          high: non_neg_integer(),
          medium: non_neg_integer(),
          low: non_neg_integer()
        }) :: 0 | 1 | nil
  def exit_status(exit_on, %{high: high, medium: medium, low: low}) do
    case exit_on do
      :high -> if high > 0, do: 1
      :medium -> if high + medium > 0, do: 1
      :low -> if high + medium + low > 0, do: 1
      _ -> 0
    end
  end

  @doc "Print the help for the rule selected by the current CLI settings."
  @spec details() :: :ok | :unknown_rule
  def details, do: details(get_env(:details))

  @doc false
  @spec details(String.t()) :: :ok | :unknown_rule
  def details(name) do
    mod = Sobelow.Registry.details(name)

    if is_nil(mod) do
      MixIO.error("A valid module was not selected.")
      :unknown_rule
    else
      apply(mod, :details, []) |> IO.puts()
    end
  end

  # `nil` means "print the default metadata block". A list means "print exactly
  # these headers", and an empty list therefore means "print none" — which is
  # what findings like `Config.HSTS` want, since they have no function, line, or
  # variable to report.
  @doc """
  Record an eligible finding in the legacy log. Pass a list to replace the default text
  headers, or supply formatted details followed by the finding.
  """
  @spec log_finding(Sobelow.Finding.t(), [String.t()] | nil) :: :ok | nil
  @spec log_finding(String.t() | keyword(), Finding.t()) :: :ok | nil
  def log_finding(finding, custom_metadata \\ nil)

  def log_finding(%Finding{} = finding, custom_metadata)
      when is_nil(custom_metadata) or is_list(custom_metadata) do
    do_log_finding(finding.type, finding, custom_metadata)
  end

  def log_finding(details, %Finding{} = finding) do
    do_log_finding(details, finding, nil)
  end

  defp do_log_finding(details, %Finding{} = finding, custom_metadata) do
    if loggable?(finding, finding.confidence) do
      Fingerprint.put(finding.fingerprint)
      FindingLog.add({details, finding, custom_metadata}, finding.confidence)
    end
  end

  @doc "Check the display threshold and both skip fingerprints before logging a finding."
  @spec loggable?(Sobelow.Finding.t(), Sobelow.Finding.confidence()) :: boolean()
  def loggable?(%Finding{} = finding, severity) do
    skipped? =
      get_env(:skip) &&
        ((finding.legacy_fingerprint &&
            Sobelow.Scan.ignored_fingerprint?(finding.legacy_fingerprint)) ||
           (finding.fingerprint && Sobelow.Scan.ignored_fingerprint?(finding.fingerprint)))

    !skipped? && meets_threshold?(severity)
  end

  @doc "Print help for every category followed by the active checks."
  @spec all_details() :: :ok
  def all_details do
    (@submodules ++ finding_modules())
    |> Enum.map(&apply(&1, :details, []))
    |> List.flatten()
    |> Enum.each(&IO.puts(&1))
  end

  @doc "Return SARIF descriptors for all built-in rules in registry order."
  @spec rules() :: [map()]
  def rules do
    @submodules
    |> Enum.flat_map(&apply(&1, :rules, []))
  end

  @doc "List the active built-in check modules in category order."
  @spec finding_modules() :: [module()]
  def finding_modules do
    @submodules
    |> Enum.flat_map(&apply(&1, :finding_modules, []))
  end

  @doc """
  Save the current scanner settings, requesting confirmation before replacing an existing
  file.
  """
  @spec save_config(Path.t()) :: :ok | nil
  def save_config(conf_file), do: save_config(conf_file, MixIO.read_file(conf_file))

  @doc false
  @spec save_config(Path.t(), {:ok, binary()} | {:error, atom()}) :: :ok | nil
  def save_config(conf_file, snapshot) do
    save_config(conf_file, snapshot, Map.new(Application.get_all_env(:sobelow)))
  end

  @doc false
  @spec save_config(Path.t(), {:ok, binary()} | {:error, atom()}, map()) :: :ok | nil
  def save_config(conf_file, snapshot, settings) do
    # Input paths are expanded before scanning and stored relative to the
    # project so committed configuration works in another checkout.
    root = Path.expand(settings[:root] || ".")
    ignored_files = Enum.map(settings[:ignored_files] || [], &Path.relative_to(&1, root))

    conf = [
      exit: settings[:exit_on],
      format: settings[:format],
      ignore: settings[:ignored],
      only: settings[:only] || [],
      ignore_files: ignored_files,
      include_mix_tasks: settings[:include_mix_tasks],
      include_scripts: settings[:include_scripts],
      legacy_skips: settings[:legacy_skips],
      out: settings[:out],
      private: settings[:private],
      router: settings[:router],
      skip: settings[:skip],
      strict: settings[:strict],
      summary: settings[:summary],
      threshold: settings[:threshold],
      verbose: settings[:verbose]
    ]

    yes? =
      if match?({:ok, _}, snapshot) do
        MixIO.yes?("The file .sobelow-conf already exists. Are you sure you want to overwrite?")
      else
        true
      end

    if yes? do
      Sobelow.SafeWrite.transaction!(conf_file, fn ->
        if MixIO.read_file(conf_file) != snapshot do
          raise Sobelow.ScanError,
                "#{conf_file} changed while preparing the save; retry the command."
        end

        Sobelow.SafeWrite.write!(
          conf_file,
          inspect(conf, limit: :infinity, printable_limit: :infinity)
        )
      end)

      MixIO.info("Updated .sobelow-conf")
    end
  end

  @doc "Check whether a confidence level meets the display threshold."
  @spec meets_threshold?(Sobelow.Finding.confidence()) :: boolean()
  def meets_threshold?(severity) do
    threshold =
      case get_env(:threshold) do
        :high -> [:high]
        :medium -> [:high, :medium]
        _ -> [:high, :medium, :low]
      end

    severity in threshold
  end

  @doc "Return the legacy collection format. SARIF shares the JSON collection path."
  @spec format() :: String.t() | nil
  def format do
    case get_env(:format) do
      "sarif" -> "json"
      format -> format
    end
  end

  @doc "Return the requested output format before choosing the collector."
  @spec output_format() :: String.t() | nil
  def output_format do
    get_env(:format)
  end

  @doc false
  @spec code_flows?() :: boolean()
  def code_flows? do
    Sobelow.Scan.next?() or output_format() == "sarif" or
      (output_format() == "txt" and get_env(:verbose) == true)
  end

  @doc "Read a scan-local setting, with the application environment as the legacy fallback."
  @spec get_env(atom()) :: term()
  def get_env(key), do: Sobelow.Scan.env(key)

  @doc false
  @spec version_check_file() :: Path.t()
  defdelegate version_check_file(), to: Sobelow.VersionCheck

  @doc false
  @spec last_version_check(Path.t()) :: {:ok, non_neg_integer()} | :error
  defdelegate last_version_check(config), to: Sobelow.VersionCheck

  @doc false
  @spec parse_remote_version(term()) :: {:ok, Version.t()} | :error
  defdelegate parse_remote_version(body), to: Sobelow.VersionCheck

  @doc """
  Look up a category, check or historical alias by name. Returns `nil` for
  an unknown name. Use `rules/0` to enumerate active checks.
  """
  @spec get_mod(String.t()) :: module() | nil
  defdelegate get_mod(name), to: Sobelow.Registry, as: :lookup

  @doc "List the categories and checks excluded by the current selection."
  @spec get_ignored() :: [module()]
  def get_ignored do
    Sobelow.Scan.ignored(&ignored_modules/0)
  end

  @doc false
  # Every module a scan should skip. `--only` is applied by ignoring whatever it
  # does not select, so categories and checks keep a single filtering path.
  @spec ignored_modules() :: [module()]
  def ignored_modules, do: Sobelow.Registry.ignored(get_env(:only) || [], get_env(:ignored) || [])

  @doc false
  @spec allowed_checks(module(), [module()], [module()]) :: [module()]
  def allowed_checks(category, submodules, skips \\ []) do
    Sobelow.Scan.allowed_checks(category, fn -> submodules -- get_ignored() end) -- skips
  end

  @doc "Check whether a parsed definition contains at least one matching call."
  @spec vuln?(Sobelow.Finding.definition()) :: boolean()
  def vuln?({vars, _, _}) do
    not Enum.empty?(vars)
  end

  @doc "Print the installed Sobelow version."
  @spec version() :: :ok
  def version do
    IO.puts(@v)
  end
end
