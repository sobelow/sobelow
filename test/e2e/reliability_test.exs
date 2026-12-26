defmodule Sobelow.ReliabilityTest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO

  test "router helpers and a reordered accepts plug leave real pipelines scannable" do
    temp_fixture_file("basic", "lib/basic_web/router.ex", """
    defmodule BasicWeb.Router do
      use BasicWeb, :router
      defp tag(scope), do: scope
      defp named(pipeline), do: pipeline
      defp helper, do: scope(:unrelated)
      pipeline :browser do
        plug :fetch_session
        plug :accepts, ["html"]
      end
      scope "/", BasicWeb do
        get "/page", PageController, :show
        post "/page", PageController, :show
        unrelated(get())
      end
    end
    """)

    report = scan("basic")
    assert [%{"pipeline" => "browser"}] = findings_for(report, "Config.Headers")
    assert [%{"pipeline" => "browser"}] = findings_for(report, "Config.CSRF")
    assert [%{"route" => "show"}] = findings_for(report, "Config.CSRFRoute")
    assert [_] = findings_for(report, "Traversal.SendFile")
  end

  test "unparsed configuration gives a diagnostic and no conclusion about HTTPS" do
    temp_fixture_file("basic", "config/prod.exs", "config :basic, [")
    {stdout, stderr} = scan_io("basic", summary: true)
    assert stderr =~ "unparseable: 1"
    assert findings_for(Jason.decode!(stdout), "Config.HTTPS") == []
  end

  test "verbose reports and retained secret findings omit the entire configuration payload" do
    temp_fixture_file("basic", "config/prod.exs", """
    config :basic, password: "SOBELOW_CANARY", neighbor: "ADJACENT_CANARY"
    """)

    {stdout, stderr} = scan_io("basic", only: ["Config.Secrets"], format: "txt", verbose: true)
    assert stdout =~ "Key: password"
    [{_, finding, _}] = Sobelow.FindingLog.log().high
    refute stdout <> stderr <> inspect(finding) =~ "CANARY"
  end

  test "inline directives cannot change the parse or suppress a neighboring function" do
    temp_fixture_file("no_router", "lib/names.ex", ~S"""
    defmodule Names do
      def read(path), do: File.read(path) # sobelow_skip ["Traversal"]
      def next(path), do: File.read(path)
      # sobelow_skip ["Traversal"] (trusted build path)
      def marked(path), do: File.read(path)
      def last(path), do: File.read(path)
    end
    """)

    {stdout, stderr} = scan_io("no_router", skip: true, summary: true, router: :none)
    assert stderr =~ "unparseable: 0"

    if function_exported?(Code, :string_to_quoted_with_comments, 2) do
      assert stderr =~ "names.ex:2:"
    end

    assert Enum.map(findings(Jason.decode!(stdout)), & &1["line"]) == [2, 3, 6]
  end

  test "the line-based fallback only inserts markers at statement boundaries" do
    source = ~S"""
    # sobelow_skip ["Traversal"]
    # qualified by a maintainer
    def marked(path), do: File.read(path)

    # sobelow_skip [invalid]
    def included(path), do: File.read(path)
    # sobelow_skip ["SQL"]
    """

    assert {:ok, {:__block__, _, [{:@, _, _}, {:def, _, _}, {:def, _, _}]}, [5]} =
             Sobelow.Parse.Directives.parse_lines(source, columns: true)

    assert {:error, _} = Sobelow.Parse.Directives.parse_lines("def broken(", [])
  end

  test "a directive inside a literal preserves the original AST and fingerprint" do
    temp_fixture_file("no_router", "lib/doc.ex", ~S"""
    defmodule Doc do
      def read(path), do: File.read(path <> ~S|# sobelow_skip ["Traversal"]|)
    end
    """)

    scan("no_router")
    [original] = Sobelow.FindingLog.log().low
    scan("no_router", skip: true)
    assert Sobelow.FindingLog.log().low == [original]
  end

  test "deprecated options keep stdout machine-readable and retired rules explain themselves" do
    args = ["--private", "--no-config", "--root", fixture_path("basic")]

    stderr =
      capture_io(:stderr, fn ->
        json = capture_io(fn -> Mix.Tasks.Sobelow.run(args ++ ~w(--with-code --format json)) end)
        assert %{"total_findings" => count} = Jason.decode!(json)
        assert is_integer(count) and count > 0
      end)

    assert stderr =~ "deprecated"

    assert_raise Mix.Error, ~r/Misc.FilePath/, fn ->
      Mix.Tasks.Sobelow.run(args ++ ~w(--only Misc.FilePath))
    end

    assert capture_io(fn -> Mix.Tasks.Sobelow.run(args ++ ~w(-d Misc.FilePath)) end) =~
             "deprecated"

    details = capture_io(fn -> Mix.Tasks.Sobelow.run(args ++ ~w(--all-details)) end)
    for mod <- Sobelow.finding_modules(), do: assert(details =~ mod.details())
  end

  test "compact and editor logging preserve the underlying finding and its hash" do
    for format <- ~w(compact flycheck) do
      scan_io("basic", format: format)

      for {_, entries} <- Sobelow.FindingLog.log(), {_, finding, _} <- entries do
        assert finding.fingerprint == Sobelow.Finding.fingerprint(finding)
      end
    end
  end
end
