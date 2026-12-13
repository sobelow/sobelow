defmodule Sobelow.Parse.Flow.Limits do
  @moduledoc false

  alias Sobelow.{Parse, Scan}

  @entry {__MODULE__, :entry}
  @bounds %{
    helper_calls: 256,
    helper_depth: 12,
    variants: 8,
    fields: 128,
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

  # Deduplicated once per source entry and bound. Losing precision never
  # removes the independent rule match.
  def reached(kind) do
    if Scan.active?() do
      {file, line} = Process.get(@entry, {nil, nil})
      value = bound(kind)

      Scan.diagnostic(%{
        file: file,
        line: line,
        status: :analysis_limit,
        limit: kind,
        value: value,
        message: "#{file}:#{line} Flow analysis reached #{kind} (#{value})"
      })
    end
  end
end
