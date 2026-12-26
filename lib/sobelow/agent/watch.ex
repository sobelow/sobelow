defmodule Sobelow.Agent.Watch do
  @moduledoc """
  Saved-file feedback for a native task host. Open one workspace per task,
  notify it after every batch of writes (including renames and deletions)
  and close it before mandatory verification.

      {:ok, task} = Sobelow.Verification.start(root: root)
      host = self()
      watch = Sobelow.Agent.Watch.open(task, &send(host, {:feedback, &1}),
        max_cache_bytes: 16 * 1024 * 1024)
      # Wait for feedback and investigate it with Watch.call/3.
      # Call Watch.refresh/1 after each batch of saved edits.
      Sobelow.Agent.Watch.close(watch)
      Sobelow.Verification.finish(task)

  The callback receives a `sobelow_changes` response for the initial scan
  and the newest requested revision. Keep it short and never call the
  workspace synchronously from the callback. Clear old feedback on edit.
  Only the worker owns the session and optional incremental cache.
  """

  alias Sobelow.Agent
  alias Sobelow.Scan.Scheduler
  alias Sobelow.Verification.Result

  @doc "Start a linked workspace. Accepts the same options as Sobelow.Agent.new/2."
  @spec open(Sobelow.Verification.t(), (map() -> term()), keyword()) :: pid()
  def open(task, publish, options \\ []) when is_function(publish, 1) do
    initial = Agent.new(task, options)

    run = fn
      :refresh, session -> Agent.call(session || initial, "sobelow_changes")
      {name, arguments}, session -> Agent.call(session || initial, name, arguments)
    end

    Scheduler.open(run, fn _, answer -> publish.(answer) end, fn -> failure(:scan_failed) end)
  end

  @doc "Schedule a refresh. Repeated saves coalesce while work is in progress."
  @spec refresh(pid()) :: :ok
  defdelegate refresh(pid), to: Scheduler

  @doc """
  Call a tool in this workspace. Returns its response. On `:busy` or `:stale_scan`,
  wait for the newest feedback before retrying with its references.
  """
  @spec call(pid(), String.t(), map()) :: map()
  def call(pid, name, arguments \\ %{}) do
    case Scheduler.request(pid, {name, arguments}) do
      {:ok, answer} -> answer
      {:error, reason} -> failure(reason)
    end
  end

  @doc "Stop the worker and discard its session, pending work and cache."
  @spec close(pid()) :: :ok
  def close(pid), do: Scheduler.close(pid, false)

  defp failure(reason), do: Agent.failure(Result.inconclusive(reason))
end
