defmodule Sobelow.Parse.UncheckedTerms.Limits do
  @moduledoc false

  alias Sobelow.Misc.BinToTerm
  alias Sobelow.{Parse, Scan}

  # These are independent per-entry budgets. Keep an upper bound even when
  # a host explicitly authorizes more work on a large call chain.
  @defaults %{etf_depth: 5, etf_clauses: 12, etf_evaluations: 256, etf_branches: 256}
  @ceilings %{etf_depth: 32, etf_clauses: 64, etf_evaluations: 4096, etf_branches: 4096}
  @keys Map.keys(@defaults)
  @state {__MODULE__, :entry}

  def defaults, do: @defaults
  def keys, do: @keys
  def switches, do: Enum.map(@keys, &{&1, :integer})
  def valid?(key, value), do: is_integer(value) and value in 1..Map.fetch!(@ceilings, key)

  def inputs(request, inputs) do
    case Map.take(request, @keys) do
      @defaults -> inputs
      limits -> Map.put(inputs, :etf_limits, limits)
    end
  end

  def at(entry, warn?, work) do
    limits = if Scan.next?(), do: Scan.env(:etf_limits), else: @defaults
    previous = Process.put(@state, %{limits: limits, evaluations: 0, branches: 0, hits: %{}})

    try do
      result = work.()
      if warn?, do: report(entry, Process.get(@state).hits)
      result
    after
      if previous, do: Process.put(@state, previous), else: Process.delete(@state)
    end
  end

  def bound(key), do: Map.fetch!(Process.get(@state).limits, key)

  def available?(count) do
    state = Process.get(@state)
    state.evaluations + count <= state.limits.etf_evaluations
  end

  def evaluate do
    state = Process.get(@state)
    Process.put(@state, %{state | evaluations: state.evaluations + 1})
  end

  def branches(count) do
    state = Process.get(@state)
    attempted = state.branches + count

    if attempted <= state.limits.etf_branches do
      Process.put(@state, %{state | branches: attempted})
      :ok
    else
      {:error, attempted}
    end
  end

  def exhausted(count) do
    hit(:evaluation_limit, :etf_evaluations, Process.get(@state).evaluations + count)
  end

  # Retain the first observed overrun for each reason and budget at this
  # entry, independent of how many times the analysis visits the same site.
  def hit(reason), do: record({reason, nil}, %{reason: reason})

  def hit(reason, key, attempted) do
    record({reason, key}, %{reason: reason, limit: key, value: bound(key), attempted: attempted})
  end

  defp record(key, details) do
    state = Process.get(@state)
    Process.put(@state, %{state | hits: Map.put_new(state.hits, key, details)})
    :ok
  end

  defp report(entry, hits) do
    for {_, details} <- Enum.sort(hits) do
      line = Parse.get_fun_line(entry.head)
      column = Parse.get_fun_column(entry.head)
      location = "#{entry.file}:#{line}:#{column}"

      message =
        "WARNING: ETF handoff analysis for #{location} was incomplete (#{describe(details)})."

      if Scan.next?() do
        Scan.diagnostic(
          Map.merge(details, %{
            status: :analysis_limit,
            rule_id: BinToTerm.id(),
            file: entry.file,
            line: line,
            column: column,
            message: message
          })
        )
      else
        Scan.warn(message, :analysis_limit, entry.file)
      end
    end
  end

  def describe(%{reason: reason, limit: key, value: value, attempted: count}),
    do: "#{label(reason)}, #{key} #{value}, attempted #{count}"

  def describe(%{reason: reason}), do: label(reason)

  defp label(reason), do: reason |> Atom.to_string() |> String.replace("_", " ")
end
