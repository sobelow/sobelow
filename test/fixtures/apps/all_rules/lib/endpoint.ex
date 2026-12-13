defmodule ChecksWeb.Endpoint do
  use Phoenix.Endpoint, otp_app: :checks
  socket("/stream", ChecksWeb.Socket, websocket: [check_origin: false])
end
