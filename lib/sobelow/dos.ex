defmodule Sobelow.DOS do
  @moduledoc """
  # Denial of Service

  The Denial of Service (DOS) attack is focused on making a
  resource (site, application, server) unavailable for the
  purpose it was designed.

  Read more about Denial of Service here:
  https://owasp.org/www-community/attacks/Denial_of_Service

  The `ListToAtom` check also covers `:erlang.list_to_atom`, and
  `BinToAtom` covers `:erlang.binary_to_atom`.

  If you wish to learn more about the specific vulnerabilities
  found within the Denial of Service category, you may run the
  following commands to find out more:

          $ mix sobelow -d DOS.StringToAtom
          $ mix sobelow -d DOS.ListToAtom
          $ mix sobelow -d DOS.BinToAtom
          $ mix sobelow -d DOS.DecodeAtoms
          $ mix sobelow -d DOS.Consult
          $ mix sobelow -d DOS.ModuleConcat
          $ mix sobelow -d DOS.Zip
          $ mix sobelow -d DOS.Decompression
          $ mix sobelow -d DOS.Tar
          $ mix sobelow -d DOS.XML
          $ mix sobelow -d DOS.CompressedFile
          $ mix sobelow -d DOS.Regex

  Denial of Service checks of all types can be ignored with the
  following command:

      $ mix sobelow -i DOS
  """
  @submodules Sobelow.Registry.checks(__MODULE__)
  use Sobelow.FindingType

  @doc "Run the selected denial of service checks for one definition, respecting inline skips."
  @spec get_vulns(Macro.t(), map(), Path.t() | nil, [module()]) :: :ok
  def get_vulns(fun, meta_file, _web_root, skip_mods \\ []) do
    allowed = Sobelow.allowed_checks(__MODULE__, @submodules, skip_mods)

    Enum.each(allowed, fn mod ->
      apply(mod, :run, [fun, meta_file])
    end)
  end

  @doc "Return the category overview printed by the CLI."
  @spec details() :: String.t()
  def details do
    @moduledoc
  end
end
