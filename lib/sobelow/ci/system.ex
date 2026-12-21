defmodule Sobelow.CI.System do
  @moduledoc """
  # Command Injection via `System`

  This submodule of the `CI` module checks for Command Injection
  vulnerabilities through usage of the `System.cmd` function.

  Ensure the the command passed to `System.cmd` is not user-controlled.

  `System.cmd` Injection checks can be ignored with the following command:

      $ mix sobelow -i CI.System
  """
  @uid 2
  @finding_type "CI.System: Command Injection via `System` function"

  use Sobelow.Finding.Definition

  @doc "Send findings about system commands to the legacy collector."
  @spec run(Macro.t(), map()) :: :ok
  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Macro.t(), map()) :: [Sobelow.Finding.t()]
  def findings(fun, meta_file) do
    confidence = if !meta_file.controller?, do: :low

    first =
      Finding.init(@finding_type, meta_file.filename, confidence)
      |> Finding.multi_from_def(fun, parse_def(fun))

    second =
      Finding.init(@finding_type, meta_file.filename, confidence)
      |> Finding.multi_from_def(fun, parse_def_shell(fun))

    first ++ second
  end

  @doc "Find dynamic executables passed to `System.cmd`."
  @spec parse_def(Macro.t()) :: Sobelow.Finding.definition()
  def parse_def(fun) do
    Parse.get_fun_vars_and_meta(fun, 0, :cmd, [:System])
  end

  @doc "Find dynamic commands passed to `System.shell`."
  @spec parse_def_shell(Macro.t()) :: Sobelow.Finding.definition()
  def parse_def_shell(fun) do
    Parse.get_fun_vars_and_meta(fun, 0, :shell, [:System])
  end
end
