defmodule SobelowTest.DOS.StringToAtomTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [index: 1, index: 2]
  alias Sobelow.DOS.StringToAtom

  test "Unsafe `String.to_atom`" do
    ast = index("render conn, String.to_atom(test)")

    assert StringToAtom.parse_def(ast) |> vuln?
  end

  test "Unsafe indirect `String.to_atom`" do
    ast = index(~S'render conn, String.to_atom(params["test"])', "params")

    assert StringToAtom.parse_def(ast) |> vuln?
  end

  test "safe `String.to_atom`" do
    ast = index(~S'render conn, String.to_atom("index")', "params")

    refute StringToAtom.parse_def(ast) |> vuln?
  end
end
