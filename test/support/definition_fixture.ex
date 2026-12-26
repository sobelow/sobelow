defmodule Sobelow.DefinitionFixture do
  @moduledoc false

  # Parse controller actions with the first expression on line 2.
  @doc false
  @spec index(String.t()) :: Macro.t()
  @spec index(String.t(), String.t()) :: Macro.t()
  def index(body, params \\ ~S'%{"test" => test}') do
    Code.string_to_quoted!("def index(conn, #{params}) do\n  #{body}\nend\n")
  end

  # Use an empty parameter string for functions with no arguments.
  @doc false
  @spec function_ast(String.t(), String.t()) :: Macro.t()
  def function_ast(params, body) do
    Code.string_to_quoted!("def func(#{params}) do\n  #{body}\nend\n")
  end
end
