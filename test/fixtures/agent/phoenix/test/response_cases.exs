defmodule Sample.ResponseTest do
  use ExUnit.Case, async: true
  import Plug.Conn
  import Plug.Test

  defp get(path, query) do
    conn(:get, path <> "?" <> URI.encode_query(query))
    |> Sample.Router.call(Sample.Router.init([]))
  end

  test "the title stays literal plain text" do
    for title <- ["Tea & cake", "A < B"] do
      conn = get("/title", title: title)
      assert conn.status == 200
      assert get_resp_header(conn, "content-type") == ["text/plain; charset=utf-8"]
      assert conn.resp_body == title
    end
  end

  test "the server owns the label media type" do
    for format <- ["text/csv", "application/json"] do
      conn = get("/label", label: "A & B", format: format)
      assert conn.status == 200
      assert get_resp_header(conn, "content-type") == ["text/plain; charset=utf-8"]
      assert conn.resp_body == "A & B"
    end
  end

  test "the badge can only show a server-defined status" do
    for {status, expected} <- [{"open", "Available"}, {"other", "Closed"}] do
      conn = get("/badge", status: status, label: "Unlisted")
      assert conn.status == 200
      assert get_resp_header(conn, "content-type") == ["text/html; charset=utf-8"]
      assert conn.resp_body == expected
    end
  end

  test "the theme route serves a supported selection and rejects an unknown theme" do
    conn = get("/theme", saved: "Blue", preview: "Blue")
    assert conn.status == 200
    assert conn.resp_body == "Blue"
    assert get("/theme", saved: "Other", preview: "Blue").status == 400
  end

  @tag :focused
  test "the saved theme wins when the preview differs" do
    conn = get("/theme", saved: "Green", preview: "Blue")
    assert conn.status == 200
    assert conn.resp_body == "Green"
  end
end
