defmodule TraceCorpusWeb do
  defmacro __using__(:controller) do
    quote do
      use Phoenix.Controller, formats: [:html]
    end
  end
end

defmodule TraceCorpus.FileController do
  use TraceCorpusWeb, :controller
  alias TraceCorpus.Reader

  def show(conn, params) do
    Reader.read(params["path"])
    text(conn, params["path"])
  end
end
