defmodule Sobelow.Vuln do
  @moduledoc """
  # Known Vulnerable Dependencies

  An application with known vulnerabilities is more easily subjected
  to automated or targeted attacks.

  If you wish to learn more about the specific vulnerabilities
  found within the Known Vulnerable Dependencies category, you may run the
  following commands to find out more:

            $ mix sobelow -d Vuln.PlugNull
            $ mix sobelow -d Vuln.CookieRCE
            $ mix sobelow -d Vuln.HeaderInject
            $ mix sobelow -d Vuln.Redirect
            $ mix sobelow -d Vuln.Coherence
            $ mix sobelow -d Vuln.Ecto

  Known Vulnerable checks of all types can be ignored with the following command:

      $ mix sobelow -i Vuln
  """
  @submodules Sobelow.Registry.checks(__MODULE__)

  alias Sobelow.{Finding, Print, Scan, Utils}
  alias Sobelow.Scan.Inputs
  use Sobelow.FindingType

  # Mix's `"plug": {...}` keys warn as unnecessarily quoted. As in Mix.Dep.Lock,
  # Elixir 1.12-1.15 silence that with `warn_on_unnecessary_quotes` and 1.16+
  # only with `emit_warnings`; the tokenizer ignores options it doesn't know.
  @lockfile_parse_opts [emit_warnings: false, warn_on_unnecessary_quotes: false]

  @doc "Run the selected dependency checks using the project's local version metadata."
  @spec get_vulns(Path.t()) :: :ok
  def get_vulns(root) do
    allowed = Sobelow.allowed_checks(__MODULE__, @submodules)

    Enum.each(allowed, fn mod ->
      apply(mod, :run, [root])
    end)
  end

  @doc "Report a dependency that matches an exact release string or a version requirement."
  @spec advisory(
          Path.t(),
          {String.t(), String.t()},
          {:exact | :requirements, [String.t()]},
          String.t(),
          String.t(),
          String.t()
        ) :: [Finding.t()]
  def advisory(root, {package, label}, criteria, detail, cve, mod) do
    with {file, raw} <- dependency_version(root, package),
         {:ok, version} <- affected_version(raw, criteria) do
      [finding(file, version, label, detail, cve, mod)]
    else
      _ -> []
    end
  end

  defp affected_version(raw, {:exact, versions}) do
    if raw in versions, do: {:ok, raw}, else: :error
  end

  defp affected_version(raw, {:requirements, requirements}) do
    with {:ok, version} <- Version.parse(raw),
         true <- Enum.any?(requirements, &Version.match?(version, &1)) do
      {:ok, version}
    else
      _ -> :error
    end
  end

  @doc false
  # Read only literal version metadata. Projects often have a committed lockfile
  # but no `deps/` tree (for example in source archives or CI before deps.get).
  # Parsing the lockfile as AST avoids executing code from the scanned project.
  @spec dependency_version(Path.t(), String.t()) :: {Path.t(), String.t()} | nil
  def dependency_version(root, package) do
    Sobelow.Scan.fetch({:dependency_version, Path.expand(root), package}, fn ->
      read_dependency_version(root, package)
    end)
  end

  defp read_dependency_version(root, package) do
    mixfile = Path.join([root, "deps", package, "mix.exs"])

    case if(selected?(mixfile), do: Sobelow.Config.get_version(mixfile)) do
      version when is_binary(version) -> {mixfile, version}
      _ -> locked_version(root, package)
    end
  end

  defp locked_version(root, package) do
    lockfile = Path.join(root, "mix.lock")

    with {:ok, {:%{}, _, entries}} <-
           Sobelow.Scan.fetch({:lockfile, Path.expand(lockfile)}, fn ->
             if selected?(lockfile), do: parse_lockfile(lockfile)
           end),
         {_name, {:{}, _, [:hex, hex_package, version | _]}} <-
           Enum.find(entries, &lock_entry?(&1, package)),
         true <- is_atom(hex_package) and Atom.to_string(hex_package) == package,
         true <- is_binary(version) do
      {lockfile, version}
    else
      _ -> nil
    end
  end

  defp selected?(path) do
    if Scan.next?() do
      # An absent dependency is optional. Let Scan.source/1 account for
      # unreadable files, dangling links and non-regular inputs.
      case Inputs.lstat(path) do
        {:error, :enoent} ->
          false

        _ ->
          ignored? = &Scan.ignored_file?(&1, Sobelow.get_env(:ignored_files))
          Scan.discover([path], ignored?)
          not ignored?.(path)
      end
    else
      Inputs.regular?(path)
    end
  end

  defp parse_lockfile(path) do
    with {:ok, source} <- Scan.source(path),
         {:ok, {:%{}, _, _}} = result <-
           Sobelow.Snapshot.fetch(:lockfile, path, fn ->
             with true <- String.valid?(source),
                  {:ok, {:%{}, _, _}} = parsed <-
                    Code.string_to_quoted(source, @lockfile_parse_opts) do
               parsed
             else
               _ -> :error
             end
           end) do
      Scan.record(path, :scanned)
      result
    else
      {:error, reason} when is_atom(reason) ->
        Scan.record(path, :unreadable, "Cannot read mix.lock")

      _ ->
        Scan.record(path, :unparseable, "Expected a literal mix.lock map")
    end
  end

  # Mix writes `"plug": {...}`, whose keys parse as atoms rather than strings.
  defp lock_entry?({name, _}, package) when is_binary(name), do: name == package
  defp lock_entry?({name, _}, package) when is_atom(name), do: Atom.to_string(name) == package
  defp lock_entry?(_entry, _package), do: false

  @doc "Send a dependency finding to the legacy collector."
  @spec print_finding(
          Path.t(),
          String.t() | Version.t(),
          String.t(),
          String.t(),
          String.t(),
          String.t()
        ) :: :ok | nil
  def print_finding(file, vsn, package, detail, cve \\ "TBA", mod) do
    finding(file, vsn, package, detail, cve, mod) |> Print.add_finding()
  end

  @doc false
  @spec finding(
          Path.t(),
          String.t() | Version.t(),
          String.t(),
          String.t(),
          String.t(),
          String.t()
        ) :: Sobelow.Finding.t()
  def finding(file, vsn, package, detail, cve, mod) do
    %Finding{
      type: "Vuln.#{mod}: Known Vulnerable Dependency - #{package} v#{vsn}",
      filename: Utils.normalize_path(file),
      attributes: %{package: package, version: to_string(vsn), details: detail, cve: cve},
      vuln_line_no: 0,
      vuln_col_no: 0,
      confidence: :high
    }
  end

  @doc "Return the dependency category overview printed by the CLI."
  @spec details() :: String.t()
  def details do
    @moduledoc
  end
end
