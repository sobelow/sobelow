defmodule Sobelow.Parse.UncheckedTerms.Budgets do
  @moduledoc false

  @type key :: :etf_depth | :etf_clauses | :etf_evaluations | :etf_branches
  @type t :: %{
          etf_depth: pos_integer(),
          etf_clauses: pos_integer(),
          etf_evaluations: pos_integer(),
          etf_branches: pos_integer()
        }

  # These are independent per-entry budgets. Keep an upper bound even when
  # a host explicitly authorizes more work on a large call chain.
  @defaults %{etf_depth: 5, etf_clauses: 12, etf_evaluations: 256, etf_branches: 256}
  @ceilings %{etf_depth: 32, etf_clauses: 64, etf_evaluations: 4096, etf_branches: 4096}
  @keys Map.keys(@defaults)

  @doc "Return the per-entry budgets applied when callers supply no overrides."
  @spec defaults() :: t()
  def defaults, do: @defaults

  @doc "List the supported analysis budget names."
  @spec keys() :: [key()]
  def keys, do: @keys

  @doc "Check that a budget is a positive integer within its supported ceiling."
  @spec valid?(key(), term()) :: boolean()
  def valid?(key, value), do: is_integer(value) and value in 1..Map.fetch!(@ceilings, key)
end
