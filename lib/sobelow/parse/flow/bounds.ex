defmodule Sobelow.Parse.Flow.Bounds do
  @moduledoc false

  # Guard constants must be available without loading scan diagnostics.
  @variants 8
  @fields 128
  @bounds %{
    helper_calls: 256,
    helper_depth: 12,
    variants: @variants,
    fields: @fields,
    choice_fields: @variants * @fields,
    field_depth: 12,
    steps: 48
  }

  def fetch!(kind), do: Map.fetch!(@bounds, kind)
end
