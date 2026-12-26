defmodule SobelowTest.XSS.ContentTypeTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  import Sobelow.DefinitionFixture, only: [index: 1]
  alias Sobelow.XSS.ContentType

  test "vulnerable put_resp_content_type" do
    ast =
      index("""
      put_resp_content_type(conn, test)
      |> send_file(200, "file.txt")
      """)

    assert ContentType.parse_def(ast) |> vuln?
  end

  test "vulnerable aliased put_resp_content_type" do
    ast =
      index("""
      Plug.Conn.put_resp_content_type(conn, test)
      |> send_file(200, "file.txt")
      """)

    assert ContentType.parse_def(ast) |> vuln?
  end

  test "vulnerable indirect aliased put_resp_content_type" do
    ast =
      index("""
      Plug.Conn.put_resp_content_type(conn, ImageMime.get(test))
      |> send_file(200, "file.txt")
      """)

    assert ContentType.parse_def(ast) |> vuln?
  end

  test "safe put_resp_content_type" do
    ast =
      index("""
      Plug.Conn.put_resp_content_type(conn, "text/plain")
      |> send_file(200, "file.txt")
      """)

    refute ContentType.parse_def(ast) |> vuln?
  end
end
