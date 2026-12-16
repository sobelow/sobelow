defmodule Selection.DownloadController do
  use SelectionWeb, :controller
  alias Selection.Fields

  def show(conn, params) do
    path = Fields.path(params)
    download(conn, path)
  end

  defp download(conn, path), do: send_file(conn, 200, path)
end
