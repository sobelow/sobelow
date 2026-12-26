defmodule Sobelow.SQL.Stream do
  @moduledoc """
  # SQL Injection in Stream

  This submodule of the `SQL` module checks for SQL injection
  vulnerabilities through usage of the `Ecto.Adapters.SQL.stream`.

  Ensure that the query is parameterized and not user-controlled.

  SQLi Stream checks can be ignored with the following command:

      $ mix sobelow -i SQL.Stream
  """
  @uid 18
  @finding_type "SQL.Stream: SQL injection"

  use Sobelow.Finding.Definition

  @doc "Send streaming query findings to the legacy collector."
  @spec run(Macro.t(), map()) :: :ok
  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Macro.t(), map()) :: [Sobelow.Finding.t()]
  def findings(fun, meta_file) do
    confidence = if !meta_file.controller?, do: :low

    Finding.init(@finding_type, meta_file.filename, confidence)
    |> Finding.multi_from_def(fun, parse_sql_def(fun), Parse.Flow.for_argument(meta_file, 1))
  end

  ## stream(repo, sql, params \\ [], opts \\ [])
  @doc """
  Find dynamic statements in qualified SQL stream calls. With lexical context,
  also consider bare and piped calls through imports of `Ecto.Adapters.SQL`.
  A local function and an import with adjacent arities can make a pipe ambiguous.
  """
  @spec parse_sql_def(Macro.t()) :: Sobelow.Finding.definition()
  def parse_sql_def(fun) do
    Parse.get_fun_vars_and_meta(fun, 1, :stream, {:required, :SQL})
  end
end
