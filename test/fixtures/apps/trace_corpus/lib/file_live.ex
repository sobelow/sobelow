defmodule TraceCorpus.FileLive do
  use Phoenix.LiveView
  alias TraceCorpus.Reader

  @impl true
  def handle_params(params, _uri, socket) do
    Reader.read(Application.fetch_env!(:trace_corpus, :document))
    {:noreply, assign(socket, :title, params["path"])}
  end

  @impl true
  def render(assigns), do: ~H"<p>{@title}</p>"
end
