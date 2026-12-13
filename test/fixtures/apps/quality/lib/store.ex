defmodule Quality.Store do
  import Plug.Conn

  # expect project_helper request SBLW019 0
  def read(path), do: File.read(path)

  # expect piped_download request SBLW021 2
  def download(path, conn), do: send_file(conn, 200, path)
end
