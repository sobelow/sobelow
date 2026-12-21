defmodule Sobelow.Misc do
  @moduledoc """
  # Miscellaneous

  This suite of tests is to be a catch-all for
  checks that don't fall neatly into the other
  detection categories.

  If you wish to learn more about the specific vulnerabilities
  found within the Miscellaneous category, you may run the
  following commands to find out more:

            $ mix sobelow -d Misc.BinToTerm

  Miscellaneous checks of all types can be ignored with the
  following command:

      $ mix sobelow -i Misc
  """
  @submodules Sobelow.Registry.checks(__MODULE__)
  use Sobelow.FindingType

  @doc "Run the selected miscellaneous checks for one definition, respecting inline skips."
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
