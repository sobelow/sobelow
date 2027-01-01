defmodule Sobelow.Parse.Flow.Limits do
  @moduledoc false

  alias Sobelow.{Parse, Scan}

  @entry {__MODULE__, :entry}

  @spec bound(atom()) :: pos_integer()
  defdelegate bound(kind), to: Sobelow.Parse.Flow.Bounds, as: :fetch!

  @doc "Attribute limit diagnostics to this entry for the duration of the callback."
  @spec at(map(), (-> result)) :: result when result: term()
  def at(entry, body) do
    previous = Process.put(@entry, {entry.file, Parse.get_fun_line(entry.head)})

    try do
      body.()
    after
      if previous, do: Process.put(@entry, previous), else: Process.delete(@entry)
    end
  end

  @doc "Report the operation and attempted number of alternatives when a join overflows."
  @spec variants(atom(), non_neg_integer()) :: true | nil
  def variants(operation, attempted) do
    report(
      :variants,
      %{operation: operation, attempted: attempted},
      " during #{operation} (#{attempted} alternatives)"
    )
  end

  @doc "Record a loss of precision for a named bound during an isolated scan."
  @spec reached(atom()) :: true | nil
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
