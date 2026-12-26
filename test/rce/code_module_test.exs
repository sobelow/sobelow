defmodule SobelowTest.RCE.CodeModuleTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [function_ast: 2]
  alias Sobelow.RCE.CodeModule

  @evil_funcs [:eval_string, :eval_file, :eval_quoted]

  test "Code Execution in Code functions" do
    Enum.each(@evil_funcs, fn evil_func ->
      ast = function_ast("eval_input", "Code.#{evil_func}(eval_input)")

      assert CodeModule.parse_def(ast, evil_func) |> vuln?
    end)
  end

  test "Safe Code functions" do
    Enum.each(@evil_funcs, fn evil_func ->
      ast = function_ast("", ~s'Code.#{evil_func}("IO.inspect(1)")')

      refute CodeModule.parse_def(ast, evil_func) |> vuln?
    end)
  end
end
