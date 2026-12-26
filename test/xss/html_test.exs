defmodule SobelowTest.XSS.HTMLTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [index: 1, index: 2]
  alias Sobelow.XSS.HTML

  test "vulnerable html" do
    ast = index("html conn, test")

    assert HTML.parse_def(ast) |> vuln?
  end

  test "vulnerable interpolated html" do
    ast = index(~S'html conn, "<h1>#{input}</h1>"', ~S'%{"input" => input}')

    assert HTML.parse_def(ast) |> vuln?
  end

  test "safe html" do
    ast = index(~S'html conn, "<h1>Safe!</h1>"', "_params")

    refute HTML.parse_def(ast) |> vuln?
  end
end
