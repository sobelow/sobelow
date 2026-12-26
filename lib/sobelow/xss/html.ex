defmodule Sobelow.XSS.HTML do
  @moduledoc """
  # XSS in `html`

  This submodule looks for XSS vulnerabilities in `html`
  calls from the Phoenix Controller.

  HTML checks can be ignored with the following command:

      $ mix sobelow -i XSS.HTML
  """
  @uid 29
  @finding_type "XSS.HTML: XSS in `html`"

  use Sobelow.Finding.Definition

  @doc "Send findings about HTML responses to the legacy collector."
  @spec run(Macro.t(), map()) :: :ok
  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Macro.t(), map()) :: [Sobelow.Finding.t()]
  def findings(fun, meta_file) do
    Finding.from_function(@finding_type, meta_file, fun, &parse_def/1)
  end

  @doc "Find dynamic bodies passed to the controller HTML helper."
  @spec parse_def(Macro.t()) :: Sobelow.Finding.definition()
  def parse_def(fun) do
    Parse.get_fun_vars_and_meta(fun, 1, :html, :Controller)
  end
end
