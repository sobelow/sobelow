defmodule Sobelow.Parse.UncheckedTerms.Limits do
  @moduledoc false

  alias Sobelow.Misc.BinToTerm
  alias Sobelow.{Parse, Scan}
  alias Sobelow.Parse.UncheckedTerms.Budgets

  @defaults Budgets.defaults()
  @keys Budgets.keys()
  @state {__MODULE__, :entry}

  @spec defaults() :: Budgets.t()
  defdelegate defaults(), to: Budgets
  @spec keys() :: [Budgets.key()]
  defdelegate keys(), to: Budgets

  @doc "Describe the integer CLI switches for the analysis budgets."
  @spec switches() :: [{Budgets.key(), :integer}]
  def switches, do: Enum.map(@keys, &{&1, :integer})

  @spec valid?(Budgets.key(), term()) :: boolean()
  defdelegate valid?(key, value), to: Budgets

  @doc "Include nondefault budgets in the inputs that identify a scan."
  @spec inputs(map(), map()) :: map()
  def inputs(request, inputs) do
    case Map.take(request, @keys) do
      @defaults -> inputs
      limits -> Map.put(inputs, :etf_limits, limits)
    end
  end

  @doc "Run under fresh per-entry counters and optionally report any exhausted limits."
  @spec at(map(), boolean(), (-> result)) :: result when result: term()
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

  @doc "Read a budget for the current entry."
  @spec bound(Budgets.key()) :: pos_integer()
  def bound(key), do: Map.fetch!(Process.get(@state).limits, key)

  @doc "Check whether the requested evaluations fit the remaining budget."
  @spec available?(non_neg_integer()) :: boolean()
  def available?(count) do
    state = Process.get(@state)
    state.evaluations + count <= state.limits.etf_evaluations
  end

  @doc "Count one evaluation and return the previous counter state."
  @spec evaluate() :: map()
  def evaluate do
    state = Process.get(@state)
    Process.put(@state, %{state | evaluations: state.evaluations + 1})
  end

  @doc "Charge branch alternatives or report the attempted total without consuming them."
  @spec branches(non_neg_integer()) :: :ok | {:error, non_neg_integer()}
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

  @doc "Record an evaluation request that exceeds the entry budget."
  @spec exhausted(non_neg_integer()) :: :ok
  def exhausted(count) do
    hit(:evaluation_limit, :etf_evaluations, Process.get(@state).evaluations + count)
  end

  # Retain the first observed overrun for each reason and budget at this
  # entry, independent of how many times the analysis visits the same site.
  @doc "Record a reason for incomplete analysis without an associated numeric bound."
  @spec hit(atom()) :: :ok
  def hit(reason), do: record({reason, nil}, %{reason: reason})

  @doc "Record the first attempted count exceeding a particular limit for this reason."
  @spec hit(atom(), Budgets.key(), non_neg_integer()) :: :ok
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

  @doc "Format a limit reason with any applicable budget and attempted count."
  @spec describe(map()) :: String.t()
  def describe(%{reason: reason, limit: key, value: value, attempted: count}),
    do: "#{label(reason)}, #{key} #{value}, attempted #{count}"

  def describe(%{reason: reason}), do: label(reason)

  defp label(reason), do: reason |> Atom.to_string() |> String.replace("_", " ")
end
