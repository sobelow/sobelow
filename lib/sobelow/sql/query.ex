defmodule Sobelow.SQL.Query do
  @moduledoc """
  # SQL Injection in Query

  This submodule of the `SQL` module checks for SQL injection
  vulnerabilities through usage of the `Ecto.Adapters.SQL.query`
  and `Ecto.Adapters.SQL.query!`.

  Ensure that the query is parameterized and not user-controlled.

  Calls are matched when they are qualified — `Repo.query(sql)` or
  `Ecto.Adapters.SQL.query(Repo, sql, [])`. A bare `query(...)` can also
  belong to Ecto when the call is in scope of an `Ecto.Adapters.SQL` import
  or the enclosing module uses `Ecto.Repo`. Nested modules inherit imports
  and aliases, but each repository needs its own `use Ecto.Repo`.

  SQLi Query checks can be ignored with the following command:

      $ mix sobelow -i SQL.Query
  """
  @uid 17
  @finding_type "SQL.Query: SQL injection"
  @query_funcs [:query, :query!]

  use Sobelow.Finding.Definition

  alias Sobelow.Parse.Flow

  @doc "Send SQL and repository query findings to the legacy collector."
  @spec run(Macro.t(), map()) :: :ok
  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Macro.t(), map()) :: [Sobelow.Finding.t()]
  def findings(fun, meta_file) do
    confidence = if !meta_file.controller?, do: :low

    first =
      Enum.flat_map(@query_funcs, fn query_func ->
        Finding.init(@finding_type, meta_file.filename, confidence)
        |> Finding.multi_from_def(
          fun,
          parse_sql_def(fun, query_func, meta_file.imports_ecto_sql?),
          Flow.for_argument(meta_file, 1),
          1
        )
      end)

    second =
      Enum.flat_map(@query_funcs, fn query_func ->
        Finding.init(@finding_type, meta_file.filename, confidence)
        |> Finding.multi_from_def(
          fun,
          parse_repo_query_def(fun, query_func, meta_file.ecto_repo?),
          Flow.for_argument(meta_file, 0),
          0
        )
      end)

    first ++ second
  end

  ## query(repo, sql, params \\ [], opts \\ [])
  @doc """
  Check the statement after the adapter's connection argument, including imports when
  requested.
  """
  @spec parse_sql_def(Macro.t(), atom(), boolean()) :: Sobelow.Finding.definition()
  def parse_sql_def(fun, type, unqualified? \\ false) do
    Parse.get_fun_vars_and_meta(fun, 1, type, module(:SQL, unqualified?))
  end

  @doc "Check the first argument of repository queries, including imports when requested."
  @spec parse_repo_query_def(Macro.t(), atom(), boolean()) :: Sobelow.Finding.definition()
  def parse_repo_query_def(fun, type, unqualified? \\ false) do
    Parse.get_fun_vars_and_meta(fun, 0, type, module(:Repo, unqualified?))
  end

  # Without a lexical index, rely on the caller's declaration metadata to
  # distinguish bare Ecto calls from unrelated local functions.
  defp module(module, true), do: module
  defp module(module, false), do: {:required, module}
end
