defmodule TraceCorpus.FileLive do
  use Phoenix.LiveView
  alias TraceCorpus.Reader

  @impl true
  def handle_params(%{"path" => requested, "title" => title}, _uri, socket) do
    Reader.read(requested)
    {:noreply, assign(socket, :title, title)}
  end

  @impl true
  def render(assigns), do: ~H"<p>{@title}</p>"
end
