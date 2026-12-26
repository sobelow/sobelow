defmodule SobelowTest.Traversal.FileModuleTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [function_ast: 2]
  alias Sobelow.Traversal.FileModule

  @evil_funcs [:read, :read!, :write, :write!, :rm, :rm!, :rm_rf, :stream, :stream!]

  @double_evil_funcs [:cp, :cp!, :cp_r, :cp_r!, :ln, :ln!, :ln_s, :ln_s!]

  test "Traversal in File functions first parameter" do
    Enum.each(@evil_funcs, fn evil_func ->
      ast = function_ast("file_name", "File.#{evil_func}(file_name)")

      assert FileModule.parse_def(ast, evil_func) |> vuln?
    end)
  end

  test "Traversal in File functions second parameter" do
    Enum.each(@double_evil_funcs, fn evil_func ->
      ast = function_ast("file_name", ~s'File.#{evil_func}("file.txt", file_name)')

      assert FileModule.parse_second_def(ast, evil_func) |> vuln?
    end)
  end

  test "Safe File functions" do
    Enum.each(@evil_funcs, fn evil_func ->
      ast = function_ast("", ~s'File.#{evil_func}("file.txt")')

      refute FileModule.parse_def(ast, evil_func) |> vuln?
    end)
  end
end
