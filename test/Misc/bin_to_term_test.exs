defmodule SobelowTest.Misc.BinToTerm do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [index: 1, index: 2]
  alias Sobelow.Misc.BinToTerm

  test "Unsafe `binary_to_term`" do
    ast = index(":erlang.binary_to_term(test)")

    assert BinToTerm.parse_def(ast) |> vuln?
  end

  test "Unsafe indirect `binary_to_term`" do
    ast = index(~S':erlang.binary_to_term(params["test"])', "params")

    assert BinToTerm.parse_def(ast) |> vuln?
  end

  test "safe `binary_to_term`" do
    ast = index(":erlang.binary_to_term(<<131, 97, 1>>)")

    refute BinToTerm.parse_def(ast) |> vuln?
  end

  test "Pipe to Piped `binary_to_term`" do
    ast = index("conn |> func(test |> :erlang.binary_to_term())")

    assert BinToTerm.parse_def(ast) |> vuln?
  end
end
