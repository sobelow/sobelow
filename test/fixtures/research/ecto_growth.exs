# Optional semantic control. Run directly with elixir on a contemporary
# runtime. The Sobelow test suite has no dependency on Ecto or a database.
Mix.install([{:ecto, "== 3.15.0"}])

defmodule OriginalProfile do
  use Ecto.Schema

  schema "profiles" do
    field(:display_name, :string)
  end
end

defmodule ExtendedProfile do
  use Ecto.Schema

  schema "profiles" do
    field(:display_name, :string)
    field(:timezone, :string)
  end
end

defmodule Form do
  @permitted [:display_name]
  def restricted(record, params), do: Ecto.Changeset.cast(record, params, @permitted)
end

for schema <- [OriginalProfile, ExtendedProfile] do
  params = %{"display_name" => "Sam", "timezone" => "UTC"}
  all = schema.__schema__(:fields)
  record = struct(schema)
  reflected = Ecto.Changeset.cast(record, params, all)
  reduced = Ecto.Changeset.cast(record, Map.take(params, ["display_name"]), all)
  fixed = Form.restricted(record, params)
  expected = if schema == OriginalProfile, do: [:display_name], else: [:display_name, :timezone]
  ^expected = Enum.sort(Map.keys(reflected.changes))
  [:display_name] = Map.keys(reduced.changes)
  [:display_name] = Map.keys(fixed.changes)
  IO.puts("#{inspect(schema)} accepted #{inspect(expected)} with reflected fields")
end
