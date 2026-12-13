defmodule ChecksWeb.Router do
  use ChecksWeb, :router

  pipeline :browser do
    plug(:fetch_session)
    plug(:accepts, ["html"])
  end

  pipeline :default do
    plug(:put_secure_browser_headers)
  end

  scope "/", ChecksWeb do
    get("/", ExampleController, :respond)
    post("/", ExampleController, :respond)
  end
end
