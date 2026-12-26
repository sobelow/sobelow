defmodule GoodRouterWithWith do
  @moduledoc false

  pipeline :browser do
    plug(:accepts, ["html"])
    plug(:fetch_session)
    plug(:protect_from_forgery, with: :clear_session)
  end
end
