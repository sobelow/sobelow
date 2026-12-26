defmodule GoodRouterWithSessionKey do
  @moduledoc false

  pipeline :browser do
    plug(:accepts, ["html"])
    plug(:fetch_session)
    plug(:protect_from_forgery, session_key: "_phoenix_csrf_token")
  end
end
