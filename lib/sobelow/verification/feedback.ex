defmodule Sobelow.Verification.Feedback do
  @moduledoc false

  alias Sobelow.Incremental
  alias Sobelow.Incremental.Budget
  alias Sobelow.Scan.Packed
  alias Sobelow.Verification.Capture

  @type cache ::
          nil
          | Incremental.t()
          | {reference(), Packed.t(), non_neg_integer(), Incremental.t() | nil}
  @type result :: {:ok, Capture.t(), cache(), map()} | {:error, Sobelow.Verification.Result.t()}

  # Only an opt-in tool session may reuse a complete observation. The task
  # binding pins the request. Recheck the build, date, review file, every
  # directory, negative lookup and content digest before reissuing it.
  # External rule packs can depend on state outside the observed inputs.
  @doc """
  Revalidate a task’s cached observation or rescan and retain feedback within the byte limit.
  """
  @spec scan(Sobelow.Request.t(), reference(), cache(), non_neg_integer()) :: result()
  def scan(request, _, _, 0), do: Capture.feedback(request)

  def scan(%{rule_packs: [_ | _]} = request, _, _, _), do: Capture.feedback(request)

  def scan(request, owner, {owner, saved, checks, previous} = cache, limit) do
    observation = Packed.read(saved)
    bytes = :erlang.external_size(cache)

    if bytes <= limit and Capture.current?(request, observation) do
      stats = %{
        cache_bytes: bytes,
        evictions: 0,
        files_reused: observation.data.coverage.scanned,
        checks_reused: checks,
        checks_run: 0,
        unchanged_inputs: 1
      }

      {:ok, observation, cache, stats}
    else
      refresh(request, owner, previous, limit, observation.manifest)
    end
  end

  def scan(request, owner, cache, limit),
    do: refresh(request, owner, Incremental.previous(cache), limit)

  defp refresh(request, owner, previous, limit, prior \\ []) do
    request = %{request | incremental: previous || true, max_cache_bytes: limit}

    with {:ok, observation, next, stats} <- Capture.feedback(request) do
      observation = prioritize_changes(observation, prior)
      {cache, stats} = retain(owner, observation, next, stats, limit)
      {:ok, observation, cache, stats}
    end
  end

  # An editing session often changes the same caller several times.
  # Check the last changed inputs first to reject an obsolete cache early.
  # A hit still requires checking every input, including negative lookups.
  defp prioritize_changes(observation, []), do: observation

  defp prioritize_changes(observation, prior) do
    known = Map.new(prior)

    {stable, changed} =
      Enum.split_with(observation.manifest, fn {key, value} -> known[key] == value end)

    %{observation | manifest: changed ++ stable}
  end

  defp retain(_, _, nil, stats, _), do: {nil, stats}

  # Count the compressed, private observation against the same budget.
  # Reserve at least three quarters of the limit for real edits. If the
  # observation is too large, keep the normal incremental cache alone.
  defp retain(owner, observation, next, stats, limit) do
    checks = Map.get(stats, :checks_run, 0) + Map.get(stats, :checks_reused, 0)
    saved = Packed.new(observation)
    cost = :erlang.external_size({owner, saved, checks, nil})

    if cost <= div(limit, 4) do
      {fitted, _, dropped} = Budget.fit(next, limit - cost)
      cache = {owner, saved, checks, fitted}

      {cache,
       %{stats | cache_bytes: :erlang.external_size(cache), evictions: stats.evictions + dropped}}
    else
      {next, stats}
    end
  end
end
