# Run inside an isolated copy with mix run --no-start verify.exs VARIANT.
# Both possible paths refer to files supplied by this fixture.
[variant] = System.argv()

expected =
  case variant do
    "live_server" -> "mix.exs"
    name when name in ["live_url", "live_pattern"] -> "mix.lock"
  end

%{phoenix_live_view: {TraceCorpus.FileLive, :show, _, _}, path_params: params} =
  Phoenix.Router.route_info(TraceCorpus.Router, "GET", "/files/mix.lock", "localhost")

Application.put_env(:trace_corpus, :document, "mix.exs")
Code.ensure_loaded!(TraceCorpus.Reader)

task =
  Task.async(fn ->
    receive do
      :run ->
        TraceCorpus.FileLive.handle_params(
          Map.put(params, "title", "sample"),
          "http://localhost/files/mix.lock?title=sample",
          %Phoenix.LiveView.Socket{}
        )
    end
  end)

pid = task.pid
targets = [{TraceCorpus.Reader, :read, 1}, {File, :read, 1}]

try do
  for target <- targets, do: 1 = :erlang.trace_pattern(target, true, [:local])
  1 = :erlang.trace(pid, true, [:call])
  send(pid, :run)
  {:noreply, _} = Task.await(task)

  for {module, fun, _} <- targets do
    receive do
      {:trace, ^pid, :call, {^module, ^fun, [^expected]}} ->
        :ok

      {:trace, ^pid, :call, {^module, ^fun, args}} ->
        raise "unexpected #{inspect(module)}.#{fun} arguments #{inspect(args)}"
    after
      1000 -> raise "missing #{inspect(module)}.#{fun} call"
    end
  end

  IO.puts("#{variant} reached Reader.read/1 and File.read/1 with #{expected}")
after
  for target <- targets, do: :erlang.trace_pattern(target, false, [:local])
end
