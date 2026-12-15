defmodule Sobelow.EditorCompilerTest do
  use ExUnit.Case, async: false

  alias Mix.Task.Compiler.Diagnostic
  alias Sobelow.Editor.{Compiler, Diagnostics}

  @moduletag :tmp_dir
  @caller """
  defmodule Demo.Controller do
    use Demo.Web, :controller
    def show(_conn, params), do: Demo.Store.read(params["path"])
  end
  """
  @helper """
  defmodule Demo.Store do
    def read(path), do: File.read(path)
  end
  """

  setup %{tmp_dir: root} do
    caller = Path.join(root, "lib/caller.ex")
    helper = Path.join(root, "lib/store.ex")
    File.mkdir_p!(Path.dirname(caller))
    File.write!(caller, @caller)
    File.write!(helper, @helper)

    File.write!(Path.join(root, "mix.exs"), """
    defmodule Demo.EditorProject do
      use Mix.Project

      def project do
        [app: :editor_test, version: "0.1.0", sobelow: [threshold: :high]]
      end
    end
    """)

    {:ok, root: root, caller: caller, helper: helper}
  end

  test "the Mix task returns diagnostics, reads project settings and leaves no cache outside ElixirLS",
       ctx do
    Mix.Project.in_project(:editor_test, ctx.root, fn _ ->
      assert {:noop, [warning, info]} = Mix.Tasks.Compile.Sobelow.run(["--return-errors"])
      assert %Diagnostic{severity: :warning, compiler_name: "Sobelow"} = warning
      assert warning.file == ctx.helper
      assert warning.message =~ "SBLW019 Traversal.FileModule"
      assert warning.message =~ "high confidence"
      assert warning.message =~ "lib/caller.ex:3:"
      assert warning.message =~ "lib/store.ex:2:"
      refute warning.message =~ ctx.root
      assert %Diagnostic{severity: :information, file: file, position: {3, col}} = info
      assert file == ctx.caller
      assert col > 1
      assert info.message =~ "Evidence for SBLW019 at lib/store.ex:2:"

      File.write!(ctx.caller, String.replace(@caller, ~s|params["path"]|, "0"))
      assert {:noop, []} = Mix.Tasks.Compile.Sobelow.run([])
      refute Process.whereis(Compiler)
    end)
  end

  test "Mix runs the compiler with each umbrella child's own files and settings", ctx do
    File.write!(Path.join(ctx.root, "mix.exs"), """
    defmodule Demo.Umbrella do
      use Mix.Project
      def project, do: [apps_path: "apps"]
    end
    """)

    [first, second] =
      for {app, level} <- [{"first", :low}, {"second", :high}] do
        root = Path.join([ctx.root, "apps", app])
        File.mkdir_p!(Path.join(root, "lib"))
        File.write!(Path.join(root, "lib/store.ex"), @helper)
        File.write!(Path.join(root, "lib/caller.ex"), @caller)

        File.write!(Path.join(root, "mix.exs"), """
        defmodule Demo.#{Macro.camelize(app)} do
          use Mix.Project
          def project, do: [app: :#{app}, version: "0.1.0", sobelow: [threshold: :#{level}]]
        end
        """)

        root
      end

    owner = start_supervised!({Agent, fn -> :running end})
    Process.register(owner, ElixirLS.LanguageServer.Server)

    Mix.Project.in_project(:editor_umbrella, ctx.root, fn _ ->
      results = Mix.Task.run("compile.sobelow")
      assert [{:noop, [_, _]}, {:noop, [_, _]}] = results
      pid = Process.whereis(Compiler)
      ref = Process.monitor(pid)

      assert {_, %{^first => %Sobelow.Snapshot{}, ^second => %Sobelow.Snapshot{}}} =
               :sys.get_state(pid)

      for root <- [first, second], do: File.rm!(Path.join(root, "lib/caller.ex"))
      Mix.Task.reenable("compile.sobelow")
      assert [warning] = Enum.flat_map(Mix.Task.run("compile.sobelow"), &elem(&1, 1))
      assert warning.message =~ "low confidence"
      assert warning.file == Path.join(first, "lib/store.ex")
      Agent.stop(owner)
      assert_receive {:DOWN, ^ref, :process, ^pid, :normal}, 5_000
    end)
  end

  test "successive builds share a snapshot only for the life of the editor", ctx do
    owner = start_supervised!({Agent, fn -> :running end})

    build = fn ->
      # Each build can run in a different short-lived process.
      run = fn -> Compiler.diagnostics(ctx.root, [], owner) end
      diagnostics = Task.async(run) |> Task.await()
      assert diagnostics == Compiler.diagnostics(ctx.root, [], nil)
      diagnostics
    end

    assert [warning, info] = initial = build.()
    pid = Process.whereis(Compiler)
    ref = Process.monitor(pid)
    assert {_, snapshots} = :sys.get_state(pid)
    assert %Sobelow.Snapshot{} = snapshots[ctx.root]
    assert {:ok, report} = Sobelow.scan(root: ctx.root)
    assert [finding] = Sobelow.Report.visible(report)
    assert warning.position == {finding.vuln_line_no, finding.vuln_col_no}
    assert info.file == ctx.caller

    File.write!(ctx.caller, "defmodule Broken do\n def fail(CANARY_PRIVATE")
    assert [low, coverage] = build.()
    assert coverage.file == ctx.caller
    assert coverage.severity == :warning
    assert coverage.message =~ "partial"
    refute coverage.message =~ "CANARY_PRIVATE"
    assert {2, _} = coverage.position
    assert low.file == ctx.helper
    assert low.message =~ "low confidence"
    refute low.message =~ "caller.ex"

    File.write!(ctx.caller, @caller)
    assert build.() == initial
    renamed = Path.join(ctx.root, "lib/new.ex")
    File.rename!(ctx.caller, renamed)
    assert [changed, marker] = build.()
    assert changed.message =~ "lib/new.ex:3:"
    refute changed.message =~ "caller.ex"
    assert marker.file == renamed
    File.rm!(renamed)
    assert build.() == [low]
    File.write!(ctx.helper, String.replace(@helper, "File.read(path)", "path"))
    assert build.() == []
    assert Process.whereis(Compiler) == pid
    Agent.stop(owner)
    assert_receive {:DOWN, ^ref, :process, ^pid, :normal}, 5_000
    refute Process.whereis(Compiler)
  end

  test "policy applies to findings and their evidence together", ctx do
    assert [warning, _] = Compiler.diagnostics(ctx.root, [only: ["Traversal"]], nil)
    assert warning.file == ctx.helper
    assert Compiler.diagnostics(ctx.root, [ignore: ["Traversal"]], nil) == []

    annotated =
      String.replace(
        @helper,
        "  def read",
        "  # sobelow_skip [\"Traversal.FileModule\"]\n  def read"
      )

    File.write!(ctx.helper, annotated)
    assert Compiler.diagnostics(ctx.root, [skip: true], nil) == []
    assert [_, _] = Compiler.diagnostics(ctx.root, [], nil)
  end

  test "both integrations report a configuration issue without disclosing values", ctx do
    file = Path.join(ctx.root, "config/prod.exs")
    File.mkdir_p!(Path.dirname(file))

    File.write!(file, """
    import Config
    config :editor_test, Demo.Endpoint, password: "CANARY_PRIVATE"
    """)

    options = [only: ["Config.Secrets"]]
    assert [warning] = Compiler.diagnostics(ctx.root, options, nil)
    assert warning.file == file
    assert warning.message =~ "SBLW010 Config.Secrets"
    refute inspect(warning) =~ "CANARY_PRIVATE"
    assert {entries, %Sobelow.Snapshot{}} = Diagnostics.scan(ctx.root, options, true)
    by_file = Diagnostics.by_uri(entries, ctx.root, true)
    assert [%{code: "SBLW010"}] = by_file[Diagnostics.uri(file)]
    refute Jason.encode!(by_file) =~ "CANARY_PRIVATE"
  end

  test "template failures preserve available positions and exclude parser payloads", ctx do
    file = Path.join(ctx.root, "lib/demo/broken.html.eex")
    File.mkdir_p!(Path.dirname(file))
    File.write!(file, "first\n<%= (CANARY_PRIVATE %>\n")
    assert {:ok, report} = Sobelow.scan(root: ctx.root, router: :none)
    assert [%{status: :unparseable, file: ^file} = parse] = report.diagnostics
    refute inspect(parse) =~ "CANARY_PRIVATE"
    assert [_, _, warning] = Compiler.diagnostics(ctx.root, [], nil)
    assert warning.file == file
    assert warning.message =~ "partial"
    refute warning.message =~ "CANARY_PRIVATE"
    assert warning.position == {parse[:line] || 1, parse[:column] || 1}
  end

  test "the editor compiler owns the incremental cache and safely switches modes", ctx do
    owner = start_supervised!({Agent, fn -> :running end})
    opts = [incremental: true, max_cache_bytes: 1_000_000, timeout_ms: 5000]
    build = fn options -> Compiler.diagnostics(ctx.root, options, owner) end
    assert [_, _] = initial = build.(opts)
    pid = Process.whereis(Compiler)
    ref = Process.monitor(pid)
    cache = fn -> :sys.get_state(pid) |> elem(1) |> Map.fetch!(ctx.root) end
    assert %Sobelow.Incremental{} = cache.()
    assert :erlang.external_size(cache.()) <= 1_000_000
    assert build.(opts) == initial
    File.write!(ctx.caller, String.replace(@caller, ~s|params["path"]|, "0"))
    assert [warning] = build.(opts)
    assert warning.message =~ "low confidence"
    assert [^warning] = build.([])
    assert %Sobelow.Snapshot{} = cache.()
    assert [^warning] = build.(Keyword.put(opts, :max_cache_bytes, 0))
    assert cache.() == true
    assert [timeout] = build.(Keyword.put(opts, :timeout_ms, 0))
    assert timeout.message =~ "timed out"
    assert cache.() == true
    File.write!(ctx.caller, @caller)
    assert build.(opts) == initial
    Agent.stop(owner)
    assert_receive {:DOWN, ^ref, :process, ^pid, :normal}, 5000
  end

  test "invalid options, missing inputs and exceptions produce safe warnings", ctx do
    for options <- [
          nil,
          [threshold: :invalid],
          [root: "/"],
          [snapshot: false],
          [incremental: %Sobelow.Incremental{}],
          [incremental: true, incremental: false],
          [max_cache_bytes: 0],
          [timeout_ms: -1],
          [only: ["Unknown"]],
          [baseline: "CANARY_PRIVATE"]
        ] do
      assert [failure] = Compiler.diagnostics(ctx.root, options, nil)
      assert failure.file == Path.join(ctx.root, "mix.exs")
      assert failure.message =~ "Scan failed"
      refute failure.message =~ "CANARY_PRIVATE"
      assert failure.position == {1, 1}
    end

    scan = fn _ -> raise "CANARY_PRIVATE" end
    assert {[%{code: "coverage"} = error], true} = Diagnostics.scan(ctx.root, [], true, scan)
    refute error.message =~ "CANARY_PRIVATE"
  end
end
