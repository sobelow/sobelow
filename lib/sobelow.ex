defmodule Sobelow do
  @moduledoc """
  Sobelow is a static analysis tool for discovering
  vulnerabilities in Phoenix applications.
  """
  @v Mix.Project.config()[:version]
  @submodules Sobelow.Registry.categories()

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

  @doc """
  Look up a category, check or historical alias by name. Returns `nil` for
  an unknown name. Use `rules/0` to enumerate active checks.
  """
  @spec get_mod(String.t()) :: module() | nil
  defdelegate get_mod(name), to: Sobelow.Registry, as: :lookup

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
