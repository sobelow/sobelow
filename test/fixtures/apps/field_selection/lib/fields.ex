defmodule Selection.Fields do
  def path(attrs) do
    attrs
    |> Map.take(["title", "path"])
    |> Map.get("path", "index.html")
  end
end
