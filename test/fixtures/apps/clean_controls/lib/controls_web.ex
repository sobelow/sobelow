# Parser inputs. None of these modules or calls run during a scan.
defmodule ControlsWeb.Router do
  use ControlsWeb, :router

  pipeline :browser do
    plug(:fetch_session)
    plug(:accepts, ["html"])
    plug(:protect_from_forgery)
    plug(:put_secure_browser_headers, %{"content-security-policy" => "default-src 'self'"})
  end

  scope "/", ControlsWeb do
    get("/", PageController, :show)
    post("/", PageController, :create)
  end
end

defmodule ControlsWeb.Endpoint do
  use Phoenix.Endpoint, otp_app: :controls
  socket("/stream", ControlsWeb.Socket, websocket: [check_origin: true])
end

defmodule ControlsWeb.PageController do
  use ControlsWeb, :controller

  def show(conn, input) do
    Ecto.Adapters.SQL.query(Repo, "SELECT $1", [input])
    File.read("guide.txt")
    send_file(conn, 200, "guide.txt")
    System.cmd("example", [input])
    String.to_existing_atom(input)
    Jason.decode(input, keys: :strings)
    Plug.Crypto.non_executable_binary_to_term(input, [:safe])
    :crypto.hash(:sha256, input)
    :ssl.connect(input, 443, verify: :verify_peer, versions: [:"tlsv1.3"])
    text(conn, input)
  end
end
