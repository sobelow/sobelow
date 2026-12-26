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
  use Sobelow.FindingType, dispatch: :function

  @doc "Return the category overview printed by the CLI."
  @spec details() :: String.t()
  def details do
    @moduledoc
  end
end
