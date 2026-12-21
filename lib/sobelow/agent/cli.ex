defmodule Sobelow.Agent.CLI do
  @moduledoc false

  alias Sobelow.Agent
  alias Sobelow.Agent.MCP
  alias Sobelow.Parse.UncheckedTerms.Limits
  alias Sobelow.Verification
  alias Sobelow.Verification.Result

  @switches [
    root: :string,
    workspace: :boolean,
    baseline: :string,
    skip: :boolean,
    include_mix_tasks: :boolean,
    include_scripts: :boolean,
    only: :string,
    ignore: :string,
    router: :string,
    no_router: :boolean,
    exit: :string,
    new_finding_threshold: :string,
    max_cache_bytes: :integer,
    timeout_ms: :integer
  ]
  @statuses %{pass: 0, needs_review: 1, inconclusive: 2}

  @doc "Parse client and operator arguments and return a configuration for the selected binary."
  @spec config(Path.t(), [String.t()]) :: {:ok, String.t()} | :error
  def config(binary, [client | argv]) do
    case options(argv) do
      {:ok, opts, budget} ->
        opts = if budget > 0, do: Keyword.put(opts, :max_cache_bytes, budget), else: opts
        Agent.Config.generate(client, binary, opts)

      _ ->
        :error
    end
  end

  def config(_, []), do: :error

  # No project option merging. The operator alone supplies startup settings.
  @doc """
  Serve tools for one operator-selected workspace and return the host process exit status.
  """
  @spec run(String.t(), [String.t()], IO.device(), IO.device()) :: 0 | 1 | 2
  def run(mode, argv, input, output) do
    with {:ok, opts, budget} <- options(argv),
         {:ok, task} <- Verification.start(opts) do
      session = Agent.new(task, max_cache_bytes: budget)
      if mode == "--agent", do: write(output, Agent.start_event(session))

      case loop(input, output, mode, session, :new) do
        :eof -> finish(mode, output, task)
        :error -> 2
      end
    else
      {:error, result} ->
        if mode == "--agent" do
          write(output, Map.put(Agent.failure(result), :event, :start))
        else
          IO.puts(:stderr, Jason.encode!(Agent.failure(result)))
        end

        2
    end
  end

  defp options(argv) do
    case OptionParser.parse(argv, strict: @switches ++ Limits.switches()) do
      {opts, [], []} ->
        settings =
          Enum.map(opts, fn
            {:no_router, true} -> {:router, :none}
            {key, value} when key in [:ignore, :only] -> {key, String.split(value, ",")}
            {key, value} when key in [:exit, :new_finding_threshold] -> {key, level(value)}
            option -> option
          end)

        case Keyword.pop(settings, :max_cache_bytes, 0) do
          {budget, settings} when budget >= 0 -> {:ok, settings, budget}
          _ -> {:error, Result.inconclusive(:invalid_options)}
        end

      _ ->
        {:error, Result.inconclusive(:invalid_options)}
    end
  end

  defp level("high"), do: :high
  defp level("medium"), do: :medium
  defp level("low"), do: :low
  defp level(_), do: :invalid

  defp loop(input, output, mode, session, phase) do
    case IO.binread(input, :line) do
      :eof ->
        :eof

      {:error, _} ->
        :error

      line ->
        {reply, next, state} = dispatch(mode, decode(line), session, phase)
        if reply, do: write(output, reply)
        loop(input, output, mode, next, state)
    end
  end

  defp decode(line) when byte_size(line) <= 65_536 do
    case Jason.decode(line) do
      {:ok, message} -> message
      {:error, _} -> :invalid_json
    end
  end

  defp decode(_), do: :too_large

  defp dispatch("--mcp", message, session, phase), do: MCP.handle(message, session, phase)

  defp dispatch("--agent", %{"name" => name} = request, session, phase)
       when is_binary(name) and
              (map_size(request) == 1 or
                 (map_size(request) == 2 and is_map_key(request, "arguments"))) do
    {answer, next} = Agent.call(session, name, Map.get(request, "arguments", %{}))
    {answer, next, phase}
  end

  defp dispatch("--agent", _, session, phase),
    do: {%{schema_version: 1, ok: false, error: :invalid_request}, session, phase}

  defp finish("--mcp", _, _), do: 0

  defp finish("--agent", output, task) do
    result = Verification.finish(task)
    summary = Verification.summary(result)

    completion =
      if result.decision == :inconclusive,
        do: Map.merge(summary, Agent.View.diagnostics(result.diagnostics)),
        else: summary

    write(output, Map.put(completion, :event, :finish))
    Map.fetch!(@statuses, result.decision)
  end

  defp write(output, value), do: IO.binwrite(output, [Jason.encode_to_iodata!(value), "\n"])
end
