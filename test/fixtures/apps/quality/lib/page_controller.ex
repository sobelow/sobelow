# Inert parser inputs. Each label describes the next expression's checked argument.
defmodule Quality.PageController do
  use QualityWeb, :controller
  alias Map, as: Keys
  alias Quality.Store
  # origin request
  def show(conn, params) do
    # expect direct request SBLW019 0
    File.read(params["path"])

    Store.read(params["path"])
    from_get(Map.get(params, "path"))
    from_constant("guide.txt")

    attrs = %{title: params["title"], fallback: "guide.txt"}
    from_field(Map.fetch!(attrs, :title), conn)
    other_field(Map.fetch!(attrs, :fallback))
    replaced_field(Map.fetch!(Map.put(attrs, :title, "fixed"), :title))

    params |> Map.fetch!("path") |> Store.download(conn)
    from_alias(Keys.fetch!(params, "statement"))
    from_nested(Map.fetch!(Map.fetch!(params, "page"), "content"), conn)
    from_key(Map.fetch!(params, unknown_key()))
    opaque(transform(params))
    from_mixed("guide.txt")
    from_mixed(transform(params))

    # expect constant_path clean SBLW019 0
    File.read("guide.txt")

    # expect constant_html clean SBLW029 1
    html(conn, "Welcome")

    # expect bound_parameter clean SBLW017 1
    Ecto.Adapters.SQL.query(Repo, "SELECT $1", [params["id"]])

    # expect unrelated_owner clean SBLW019 0
    Other.read(params["path"])
  end

  # expect existing_get request SBLW019 0
  defp from_get(value), do: File.read(value)

  # expect private_literal fixed SBLW019 0
  defp from_constant(value), do: File.read(value)

  # expect selected_field request SBLW029 1
  defp from_field(value, conn), do: html(conn, value)

  # expect sibling_field fixed SBLW019 0
  defp other_field(value), do: File.read(value)

  # expect overwritten fixed SBLW019 0
  defp replaced_field(value), do: File.read(value)

  # expect alias request SBLW017 1
  defp from_alias(value), do: Ecto.Adapters.SQL.query(Repo, value, [])

  # expect nested request SBLW029 1
  defp from_nested(value, conn), do: html(conn, value)

  # expect dynamic_key unknown SBLW019 0
  defp from_key(value), do: File.read(value)

  # expect opaque_helper unknown SBLW019 0
  defp opaque(value), do: File.read(value)

  # expect mixed_callers unknown SBLW019 0
  defp from_mixed(value), do: File.read(value)
end

defmodule Quality.AliasController do
  use QualityWeb, :controller
  alias Unmodeled.Fields, as: Map

  def show(_conn, params), do: from_other(Map.fetch!(params, "key"))

  # expect shadowed_map unknown SBLW019 0
  defp from_other(value), do: File.read(value)
end

defmodule Quality.AbsentController do
  use QualityWeb, :controller

  def show(_conn, params) do
    Map.fetch!(%{present: "fixed"}, :absent)
    unreachable(params["path"])
  end

  # expect absent_key unreachable SBLW019 0
  defp unreachable(value), do: File.read(value)
end
