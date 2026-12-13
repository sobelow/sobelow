defmodule TraceCorpus.Router do
  use Phoenix.Router
  import Phoenix.LiveView.Router

  pipeline :browser do
    plug(:fetch_session)
  end

  scope "/" do
    pipe_through(:browser)
    live("/files/:path", TraceCorpus.FileLive, :show)
  end
end
