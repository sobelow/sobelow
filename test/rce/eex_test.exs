defmodule SobelowTest.RCE.EExTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [function_ast: 2]
  alias Sobelow.RCE.EEx

  @evil_funcs [:eval_string, :eval_file]

  test "Code Execution in EEx functions" do
    Enum.each(@evil_funcs, fn evil_func ->
      ast = function_ast("eval_input", "EEx.#{evil_func}(eval_input)")

      assert EEx.parse_def(ast, evil_func) |> vuln?
    end)
  end

  test "Safe EEx functions" do
    Enum.each(@evil_funcs, fn evil_func ->
      ast = function_ast("", ~s'EEx.#{evil_func}("IO.inspect(1)")')

      refute EEx.parse_def(ast, evil_func) |> vuln?
    end)
  end
end
