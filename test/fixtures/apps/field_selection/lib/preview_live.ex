defmodule Selection.PreviewLive do
  use Phoenix.LiveView
  alias Selection.Fields

  def handle_event("preview", payload, socket) do
    path = Fields.path(payload)
    preview(path)
    socket = assign(socket, :title, payload["title"])
    {:noreply, assign(socket, :path, path)}
  end

  def handle_params(params, _uri, socket) do
    open(Fields.path(params))
    {:noreply, socket}
  end

  defp preview(path), do: File.read(path)
  defp open(path), do: File.read(path)

  def render(assigns) do
    ~H"""
    <h1>{raw(@title)}</h1>
    <p>{raw(@path)}</p>
    """
  end
end
