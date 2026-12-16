# Trusted host for the adapter replay. Start Elixir outside the fixture.
# Expose only tool responses and benchmark counters on the private test pipe.
defmodule Native do
  alias Sobelow.{Agent, Verification}

  def run(root, bytes) do
    {:ok, :done, result} =
      Verification.run([root: root, exit: :high], fn task ->
        session = Agent.new(task, max_cache_bytes: bytes)
        write(%{event: :start, ok: true})

        IO.stream(:stdio, :line)
        |> Enum.reduce(session, fn line, current ->
          request(Jason.decode!(line), current)
        end)

        :done
      end)

    write(Verification.summary(result))
  end

  defp request(%{"name" => name, "arguments" => args}, current) do
    {answer, next} = Agent.call(current, name, args)
    write(answer)
    next
  end

  defp request("stats", current) do
    keys = [
      :cache_bytes,
      :files_reused,
      :checks_reused,
      :checks_run,
      :checks_only_files,
      :unchanged_inputs
    ]

    write(Map.take(Agent.stats(current), keys))
    current
  end

  defp write(value), do: IO.puts(Jason.encode_to_iodata!(value))
end

[root, bytes] = System.argv()
Native.run(root, String.to_integer(bytes))
