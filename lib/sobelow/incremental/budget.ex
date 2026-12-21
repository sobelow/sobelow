defmodule Sobelow.Incremental.Budget do
  @moduledoc false

  # Prefer results and entry-point evidence over intermediate syntax.
  # Use stable paths as a tie breaker so the same edit does not churn
  # the retained set based on worker completion order.
  @priority %{checks: 0, flow: 1, metadata: 2, handoffs: 3, template: 3}

  @doc "Retain artifacts in priority order and return the cache, byte size and eviction count."
  @spec fit(Sobelow.Incremental.t(), non_neg_integer() | :infinity) ::
          {Sobelow.Incremental.t() | nil, non_neg_integer(), non_neg_integer()}
  def fit(cache, limit) do
    bytes = :erlang.external_size(cache)

    if limit == :infinity or bytes <= limit do
      {cache, bytes, 0}
    else
      evict(%{cache | projects: %{}}, cache.projects, limit)
    end
  end

  defp evict(empty, projects, limit) do
    entries =
      for {project, items} <- projects, {{kind, _} = key, value} <- items do
        {Map.get(@priority, kind, 4), project, key, value}
      end

    remaining = limit - :erlang.external_size(empty)
    {kept, _, count} = entries |> Enum.sort() |> Enum.reduce({%{}, remaining, 0}, &keep/2)

    if map_size(kept) == 0 do
      {nil, 0, count}
    else
      cache = %{empty | projects: kept}
      {cache, :erlang.external_size(cache), count}
    end
  end

  # Map headers have fixed width. Charge each new project once. Standalone
  # external sizes include a version byte, so this is a conservative bound.
  defp keep({_, project, key, value}, {projects, remaining, count}) do
    items = Map.get(projects, project, %{})
    overhead = if map_size(items) == 0, do: size(project, %{}), else: 0
    cost = overhead + size(key, value)

    if cost <= remaining do
      {Map.put(projects, project, Map.put(items, key, value)), remaining - cost, count}
    else
      {projects, remaining, count + 1}
    end
  end

  defp size(key, value), do: :erlang.external_size(key) + :erlang.external_size(value)
end
