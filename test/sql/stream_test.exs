defmodule SobelowTest.SQL.StreamTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  alias Sobelow.SQL.Stream

  test "SQL injection in `SQL.stream`" do
    ast = query_ast("SQL.stream(Repo, sql, [])")

    assert Stream.parse_sql_def(ast) |> vuln?
  end

  test "Safe `SQL.stream`" do
    ast = query_ast(~s'SQL.stream(Repo, "SELECT * FROM users", [])')

    refute Stream.parse_sql_def(ast) |> vuln?
  end

  @spec query_ast(String.t()) :: Macro.t()
  defp query_ast(body) do
    Code.string_to_quoted!("""
    def query(%{"sql" => sql}) do
      #{body}
    end
    """)
  end
end
