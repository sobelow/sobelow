defmodule Sample.Badge do
  import Phoenix.Controller

  def render_status(conn, status), do: html(conn, status)
  def render_theme(conn, theme), do: html(conn, theme)
end
