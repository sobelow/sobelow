defmodule Sobelow.Parse.UncheckedTerms.Budgets do
  @moduledoc false

  # These are independent per-entry budgets. Keep an upper bound even when
  # a host explicitly authorizes more work on a large call chain.
  @defaults %{etf_depth: 5, etf_clauses: 12, etf_evaluations: 256, etf_branches: 256}
  @ceilings %{etf_depth: 32, etf_clauses: 64, etf_evaluations: 4096, etf_branches: 4096}
  @keys Map.keys(@defaults)

  def defaults, do: @defaults
  def keys, do: @keys
  def valid?(key, value), do: is_integer(value) and value in 1..Map.fetch!(@ceilings, key)
end
