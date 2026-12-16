defmodule Sobelow.Parse.Flow.Limits do
  @moduledoc false

  alias Sobelow.{Parse, Scan}

  @entry {__MODULE__, :entry}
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

  def bound(kind), do: Map.fetch!(@bounds, kind)

  def at(entry, body) do
    previous = Process.put(@entry, {entry.file, Parse.get_fun_line(entry.head)})

    try do
      body.()
    after
      if previous, do: Process.put(@entry, previous), else: Process.delete(@entry)
    end
  end

  def variants(operation, attempted) do
    report(
      :variants,
      %{operation: operation, attempted: attempted},
      " during #{operation} (#{attempted} alternatives)"
    )
  end

  def reached(kind), do: report(kind, %{}, "")

  # Report the first loss of precision once per entry and bound. A later
  # operation with a different count should not create another diagnostic.
  defp report(kind, details, suffix) do
    if Scan.active?() do
      {file, line} = Process.get(@entry, {nil, nil})
      value = bound(kind)

      Scan.fetch({__MODULE__, file, line, kind}, fn ->
        %{
          file: file,
          line: line,
          status: :analysis_limit,
          limit: kind,
          value: value,
          message: "#{file}:#{line} Flow analysis reached #{kind} (#{value})#{suffix}"
        }
        |> Map.merge(details)
      end)
      |> Scan.diagnostic()
    end
  end
end
