defmodule Sobelow.RCE.EEx do
  @moduledoc """
  # Insecure EEx evaluation

  If user input is passed to EEx eval functions, it may result in
  arbitrary code execution. The root cause of these issues is often
  directory traversal.

  EEx checks can be ignored with the following command:

      $ mix sobelow -i RCE.EEx
  """
  @uid 16
  @finding_type "RCE.EEx: Code Execution in EEx template eval"

  use Sobelow.Finding.Definition
  @eex_funs [:eval_string, :eval_file]

  @doc "Send findings about EEx evaluation to the legacy collector."
  @spec run(Macro.t(), map()) :: :ok
  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Macro.t(), map()) :: [Sobelow.Finding.t()]
  def findings(fun, meta_file) do
    confidence = if !meta_file.controller?, do: :low

    Enum.flat_map(@eex_funs, fn eex_fun ->
      "RCE.EEx: Code Execution in `EEx.#{eex_fun}`"
      |> Finding.init(meta_file.filename, confidence)
      |> Finding.multi_from_def(fun, parse_def(fun, eex_fun))
    end)
  end

  @doc "Find dynamic template arguments to the selected `EEx` function."
  @spec parse_def(Macro.t(), atom()) :: Sobelow.Finding.definition()
  def parse_def(fun, eex_fun) do
    Parse.get_fun_vars_and_meta(fun, 0, eex_fun, [:EEx])
  end
end
