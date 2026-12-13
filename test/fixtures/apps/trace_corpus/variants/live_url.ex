defmodule TraceCorpus.FileLive do
  use Phoenix.LiveView
  alias TraceCorpus.Reader

  @impl true
  def handle_params(params, _uri, socket) do
    Reader.read(params["path"])
    {:noreply, assign(socket, :title, params["path"])}
  end

  @impl true
  def render(assigns), do: ~H"<p>{@title}</p>"
end
