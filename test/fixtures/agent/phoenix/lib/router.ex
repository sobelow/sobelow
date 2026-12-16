defmodule Sample.Router do
  use Phoenix.Router

  pipeline :input do
    plug(:fetch_query_params)
  end

  scope "/" do
    pipe_through(:input)

    get("/title", Sample.PageController, :title)
    get("/label", Sample.PageController, :label)
    get("/theme", Sample.PageController, :theme)
    get("/badge", Sample.PageController, :badge)
  end
end
