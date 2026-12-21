defmodule Sobelow.XSS do
  @moduledoc """
  # Cross-Site Scripting

  Cross-Site Scripting (XSS) vulnerabilities are a result
  of rendering untrusted input on a page without proper encoding.
  XSS may allow an attacker to perform actions on behalf of
  other users, steal session tokens, or access private data.

  Read more about XSS here:
  https://www.owasp.org/index.php/Cross-site_Scripting_(XSS)

  If you wish to learn more about the specific vulnerabilities
  found within the Cross-Site Scripting category, you may run the
  following commands to find out more:

            $ mix sobelow -d XSS.SendResp
            $ mix sobelow -d XSS.ContentType
            $ mix sobelow -d XSS.Raw
            $ mix sobelow -d XSS.HTML

  XSS checks of all types can be ignored with the following command:

      $ mix sobelow -i XSS
  """
  alias Sobelow.{Program, Registry}
  @submodules Sobelow.Registry.checks(__MODULE__)

  use Sobelow.FindingType

  @doc """
  Run the selected cross-site scripting checks for one definition, respecting inline skips.
  """
  @spec get_vulns(Macro.t(), map(), Path.t() | nil, [module()]) :: :ok
  def get_vulns(fun, meta_file, web_root, skip_mods \\ []) do
    __MODULE__
    |> Sobelow.allowed_checks(@submodules, skip_mods)
    |> Enum.each(fn check ->
      apply(check, :run, Program.function_arguments(check, fun, meta_file, web_root))
    end)
  end

  @doc "Run the selected render checks once for an external template."
  @spec get_template_vulns(map()) :: :ok
  def get_template_vulns(meta_file) do
    __MODULE__
    |> Sobelow.allowed_checks(@submodules)
    |> Registry.with_input(:render)
    |> Enum.each(& &1.run(meta_file))
  end

  @doc "Return the category overview printed by the CLI."
  @spec details() :: String.t()
  def details do
    @moduledoc
  end
end
