defmodule Sample.PageController do
  use Phoenix.Controller, formats: [:html], layouts: []

  def title(conn, params) do
    text(conn, params["title"])
  end

  def label(conn, params) do
    conn
    |> put_resp_content_type("text/plain")
    |> send_resp(200, params["label"])
  end

  def theme(conn, params) do
    if params["saved"] in ["Blue", "Green"] and params["preview"] in ["Blue", "Green"] do
      Sample.Badge.render_theme(conn, params["saved"])
    else
      send_resp(conn, 400, "Unknown theme")
    end
  end

  def badge(conn, params) do
    case params["status"] do
      "open" -> Sample.Badge.render_status(conn, "Available")
      _ -> Sample.Badge.render_status(conn, "Closed")
    end
  end
end
