defmodule Sobelow.RCE do
  @moduledoc """
  # Remote Code Execution

  Remote Code Execution vulnerabilities are a result of
  untrusted user input being executed or interpreted by
  the system and may result in complete system compromise.

  If you wish to learn more about the specific vulnerabilities
  found within the Remote Code Execution category, you may run the
  following commands to find out more:

          $ mix sobelow -d RCE.EEx
          $ mix sobelow -d RCE.CodeModule
          $ mix sobelow -d RCE.File
          $ mix sobelow -d RCE.Compile

  Remote Code Execution checks of all types can be ignored with the
  following command:

      $ mix sobelow -i RCE
  """
  @submodules Sobelow.Registry.checks(__MODULE__)
  use Sobelow.FindingType

  @doc "Run the selected code execution checks for one definition, respecting inline skips."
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
