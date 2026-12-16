# Run from a trusted Sobelow checkout, with the target quiescent.
# Only aggregate measurements should leave the process.
defmodule Qualify do
  alias Sobelow.{Agent, Verification}
  alias Sobelow.Parse.UncheckedTerms.Limits

  @switches [root: :string, workspace: :boolean, timeout_ms: :integer, max_cache_bytes: :integer]
  @stats ~w(cache_bytes files_reused checks_reused checks_run checks_only_files evictions unchanged_inputs etf_entries etf_candidates etf_fallbacks)a

  def run(args) do
    with {opts, [], []} <- OptionParser.parse(args, strict: @switches ++ Limits.switches()),
         {budget, request} when budget >= 0 <-
           Keyword.pop(opts, :max_cache_bytes, 16 * 1024 * 1024),
         {:ok, task} <- measured(:start, fn -> Verification.start([exit: :high] ++ request) end) do
      session = Agent.new(task, max_cache_bytes: budget)
      {first, _} = Agent.call(session, "sobelow_scan", %{"scan" => "start", "limit" => 1})

      emit(%{
        coverage: first.coverage,
        files: first.files,
        diagnostics: first.diagnostics,
        ci_exit: first.ci_exit
      })

      {cold, session} = feedback(session, first, :cold, budget)
      {warm, _} = feedback(session, first, :warm, budget)
      result = measured(:finish, fn -> Verification.finish(task) end)
      final = measured(:confirm, fn -> Verification.confirm(task, result) end)
      summary = Verification.summary(final)
      emit(Map.take(summary, [:decision, :reasons, :diagnostics, :coverage, :analysis_limits]))

      if cold and warm and final.decision == :pass and final.ci_exit == first.ci_exit,
        do: 0,
        else: 2
    else
      {:error, result} ->
        emit(
          Map.take(Verification.summary(result), [
            :decision,
            :reasons,
            :diagnostics,
            :coverage,
            :analysis_limits
          ])
        )

        2

      _ ->
        emit(%{error: :invalid_options})
        2
    end
  end

  defp feedback(session, first, phase, budget) do
    {reply, next} = measured(phase, fn -> Agent.call(session, "sobelow_changes") end)
    stats = Map.take(Agent.stats(next), @stats)

    equal =
      reply.ok and reply.coverage == :complete and reply.total == 0 and
        reply.counts.unchanged == first.total and reply.ci_exit == first.ci_exit

    bounded = Map.get(stats, :cache_bytes, 0) <= budget

    emit(%{phase: phase, equivalent: equal, within_budget: bounded, stats: stats})
    {equal and bounded, next}
  end

  defp measured(phase, fun) do
    {us, result} = :timer.tc(fun)
    emit(%{phase: phase, ms: div(us, 1000), vm_bytes: :erlang.memory(:total)})
    result
  end

  defp emit(record), do: IO.puts(Jason.encode_to_iodata!(record))
end

:code.del_path(~c".")
System.halt(Qualify.run(System.argv()))
