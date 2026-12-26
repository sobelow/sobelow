defmodule SobelowTest.DOS.BinaryToAtomTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [index: 1, index: 2]
  alias Sobelow.DOS.BinToAtom

  test "Unsafe atom interpolation" do
    ast = index(~S'render conn, :"foo#{test}"')

    assert BinToAtom.parse_def(ast) |> vuln?
  end

  test "Unsafe indirect atom interpolation" do
    ast = index(~S'render conn, :"foo#{params["test"]}"', "params")

    assert BinToAtom.parse_def(ast) |> vuln?
  end

  test "safe atom interpolation" do
    ast = index(~S'render conn, :"foo#{1}"', "params")

    refute BinToAtom.parse_def(ast) |> vuln?
  end
end
