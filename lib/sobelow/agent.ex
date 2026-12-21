defmodule Sobelow.Agent do
  @moduledoc """
  Read-only, workspace-scoped tools for a trusted Sobelow host.

      {:ok, task} = Sobelow.Verification.start(root: root)
      session = Sobelow.Agent.new(task)
      {reply, session} = Sobelow.Agent.call(session, "sobelow_scan", %{"limit" => 5})
      {changes, _session} = Sobelow.Agent.call(session, "sobelow_changes", %{"to" => reply.scan})

  Keep the returned session private and pass it to the next call. Only the
  reply is suitable for a tool client. The starting scan and three recent
  scans are available for follow-up. Drop the session to release all state.
  For repeated feedback, set a positive `:max_cache_bytes` on the session
  to keep an incremental cache and, when it fits, one complete observation
  in private host memory. Reuse requires revalidating all observed inputs.
  The default is 0.
  This bounds the retained cache's external term size, not peak memory.
  Verification requests are advisory. The host must still call
  `Sobelow.Verification.finish/1` on the task.
  """

  alias Sobelow.Agent.{Guidance, Tools, View}
  alias Sobelow.Comparison
  alias Sobelow.Comparison.Delta
  alias Sobelow.Verification
  alias Sobelow.Verification.Result

  @derive {Inspect, only: []}
  defstruct [:task, :start, :cache, :max_cache_bytes, recent: [], stats: %{}]
  @opaque t :: %__MODULE__{}

  @doc "Create a local session bound to a verified task start."
  @spec new(Verification.t(), keyword()) :: t()
  def new(task, options \\ [])
  def new(task, []), do: new(task, max_cache_bytes: 0)

  def new(task, options) do
    with [max_cache_bytes: limit] when is_integer(limit) and limit >= 0 <- options,
         initial when not is_nil(initial) <- Verification.initial(task) do
      %__MODULE__{task: task, start: entry(initial), max_cache_bytes: limit}
    else
      _ -> raise ArgumentError, "expected a task and a non-negative max_cache_bytes"
    end
  end

  @doc "Host-only statistics for the last successful feedback scan."
  @spec stats(t()) :: map()
  def stats(%__MODULE__{stats: stats}), do: stats

  @doc false
  @spec start_event(t()) :: map()
  def start_event(%__MODULE__{start: start}) do
    %{
      event: :start,
      schema_version: 1,
      ok: true,
      start: start.ref,
      coverage: :complete,
      ci_exit: start.data.ci_exit,
      ci_reason: Result.ci_reason(start.data.ci_exit)
    }
  end

  @doc "Tool names, descriptions and JSON Schema inputs shared by all adapters."
  @spec tools() :: [map()]
  defdelegate tools(), to: Tools, as: :list

  @doc """
  Call one tool with a string name and string-keyed arguments.
  Returns a versioned JSON-ready response and the updated session.
  """
  @spec call(t(), String.t(), map()) :: {map(), t()}
  def call(%__MODULE__{} = session, name, args \\ %{}) do
    result =
      with :ok <- Tools.validate(name, args) do
        execute(session, name, args)
      end

    case result do
      {:ok, data, next} ->
        {Map.merge(data, %{schema_version: 1, ok: true, start: session.start.ref}), next}

      {:error, %Result{} = failure} ->
        {session_failure(failure), session}

      {:error, reason} ->
        error = Tools.error(name, reason)
        {retry_hint(error, session, args), session}
    end
  end

  # Never resolve a mismatched pair automatically. Offer a retry only if
  # this exact opaque finding reference belongs to one retained scan here.
  defp retry_hint(%{error: reason} = error, session, %{"finding" => ref})
       when reason in [:unknown_scan, :unknown_finding] do
    case Enum.filter([session.start | session.recent], &Map.has_key?(&1.ids, ref)) do
      [entry] ->
        Map.merge(error, %{
          hint:
            "This finding belongs to a different scan. Confirm the occurrence before using retry_arguments.",
          retry_arguments: View.arguments(entry, entry.ids[ref])
        })

      _ ->
        error
    end
  end

  defp retry_hint(error, _, _), do: error

  # Only an existing session has a complete starting scan. Keep its
  # observations separate from the failure of the current scan.
  defp session_failure(%Result{reasons: [:incomplete_coverage]} = result) do
    Map.merge(failure(result), %{
      start_arguments: %{"scan" => "start", "limit" => 25},
      hint:
        "Call sobelow_scan with start_arguments to check the original findings before proposing tests. " <>
          "This is historical evidence only. Restore coverage and rescan. Complete coverage can still give CI exit 1."
    })
  end

  defp session_failure(result), do: failure(result)

  @doc false
  @spec failure(Result.t()) :: map()
  def failure(result) do
    result
    |> Verification.summary()
    |> Map.merge(View.diagnostics(result.diagnostics))
    |> Map.merge(%{ok: false, error: hd(result.reasons)})
  end

  defp execute(session, "sobelow_rule", %{"rule" => key}) do
    with {:ok, description} <-
           Guidance.lookup(key, Verification.initial(session.task).custom_rules) do
      {:ok, description, session}
    end
  end

  defp execute(session, "sobelow_scan", args) do
    with {:ok, scan, next} <- resolve(session, args["scan"]) do
      {:ok, View.scan(scan, args), next}
    end
  end

  defp execute(session, "sobelow_changes", args) do
    with {:ok, left} <- stored(session, args["from"] || "start"),
         {:ok, right, next} <- resolve(session, args["to"]),
         {:ok, diff} <- compare(left, right) do
      policy =
        if left.ref == session.start.ref,
          do: Verification.advisory(session.task, diff, right.skips),
          else: %{}

      {:ok, Map.merge(View.changes(diff, left, right, args), policy), next}
    end
  end

  defp execute(session, "sobelow_explain", args) do
    with {:ok, entry, row} <- target(session, args) do
      {:ok, View.explain(entry, row, args), session}
    end
  end

  defp execute(session, "sobelow_verify", args) do
    with {:ok, original, row} <- target(session, args),
         {:ok, current} <- Verification.refresh(session.task) do
      case Verification.evaluate(session.task, current) do
        %{decision: :inconclusive} = result ->
          {:error, result}

        result ->
          right = entry(current)
          data = View.changes(result.comparison, session.start, right, args)

          answer =
            result
            |> Verification.summary()
            |> Map.delete(:action)
            |> Map.merge(data)
            |> Map.merge(%{advisory: true, target: recheck(original, row, right)})

          {:ok, answer, retain(session, right)}
      end
    end
  end

  defp recheck(nil, nil, _), do: nil

  defp recheck(left, row, right) do
    row
    |> Delta.compare(right.data.rows[row.id])
    |> View.change(left, right)
    |> Map.put(:from, left.ref)
  end

  defp compare(%{build: build} = left, %{build: build} = right) do
    case Comparison.diff(left.data, right.data) do
      {:ok, _} = result -> result
      {:error, reason} -> {:error, Result.inconclusive(reason)}
    end
  end

  defp compare(_, _), do: {:error, Result.inconclusive(:build_changed)}

  defp target(session, %{"scan" => ref, "finding" => finding}) do
    with {:ok, scan} <- stored(session, ref) do
      case Map.fetch(scan.ids, finding) do
        {:ok, id} -> {:ok, scan, scan.data.rows[id]}
        :error -> {:error, :unknown_finding}
      end
    end
  end

  defp target(_, _), do: {:ok, nil, nil}

  defp resolve(session, nil) do
    with {:ok, current, cache, stats} <-
           Verification.feedback(session.task, session.cache, session.max_cache_bytes) do
      scan = entry(current)
      {:ok, scan, retain(%{session | cache: cache, stats: stats}, scan)}
    end
  end

  defp resolve(session, ref) do
    with {:ok, scan} <- stored(session, ref), do: {:ok, scan, session}
  end

  defp stored(session, "start"), do: {:ok, session.start}

  defp stored(session, ref) do
    case Enum.find([session.start | session.recent], &(&1.ref == ref)) do
      nil -> {:error, :unknown_scan}
      scan -> {:ok, scan}
    end
  end

  defp retain(session, scan), do: %{session | recent: [scan | Enum.take(session.recent, 2)]}

  defp entry(scan) do
    refs = Map.new(scan.data.rows, fn {id, _} -> {id, token("F")} end)

    %{
      ref: token("S"),
      build: scan.build,
      skips: scan.skips,
      data: scan.data,
      diagnostics: scan.diagnostics,
      refs: refs,
      ids: Map.new(refs, fn {id, ref} -> {ref, id} end)
    }
  end

  defp token(prefix),
    do: prefix <> Base.url_encode64(:crypto.strong_rand_bytes(12), padding: false)
end
