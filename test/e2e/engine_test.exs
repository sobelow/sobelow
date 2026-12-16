defmodule Sobelow.EngineTest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO
  alias Sobelow.{FindingLog, Fingerprint, MetaLog, Report, Request, Scan, ScanError}

  for name <- ~w(basic malformed no_router no_router_legacy secrets) do
    @name name
    test "CLI and library agree on #{@name} locations and skip identities" do
      cli = scan_report(@name, format: "sarif")
      assert {:ok, report} = Sobelow.scan(%Request{root: fixture_path(@name)})
      assert report.status == :complete
      assert report.exit_status == 0
      assert cli.findings == report.findings
      assert report.counts.pending == 0
      assert Report.visible(report) == report.findings
      assert Enum.all?(report.findings, &(&1.rule in report.rules))
    end
  end

  test "stale application options cannot control a scan or redirect its output" do
    root = fixture_path("basic")

    conflicting = [
      root: "not-a-directory",
      format: "txt",
      ignored: ["XSS"],
      threshold: :high,
      out: root,
      skip: true
    ]

    for {key, value} <- conflicting do
      previous = Application.fetch_env(:sobelow, key)

      on_exit(fn ->
        case previous do
          {:ok, original} -> Application.put_env(:sobelow, key, original)
          :error -> Application.delete_env(:sobelow, key)
        end
      end)

      Application.put_env(:sobelow, key, value)
    end

    {cli, stdout, _} = scan_result("basic", only: ["XSS"])
    assert Jason.decode!(stdout)["total_findings"] > 0
    assert {:ok, report} = Sobelow.scan(root: root, only: ["XSS"])
    assert report.findings == cli.findings
    assert report.root == root
    for {key, value} <- conflicting, do: assert(Application.fetch_env!(:sobelow, key) == value)
  end

  test "concurrent requests do not register collectors or leak options" do
    original_env = Map.new(Application.get_all_env(:sobelow))
    scan("basic", only: ["SQL"])

    requests =
      for i <- 1..24 do
        if rem(i, 2) == 0, do: {"basic", "XSS.Raw"}, else: {"secrets", "Config.Secrets"}
      end

    requests
    |> Task.async_stream(
      fn {name, rule} ->
        {:ok, report} = Sobelow.scan(root: fixture_path(name), only: [rule])
        assert report.findings != []
        assert Enum.all?(report.findings, &(&1.rule == Sobelow.get_mod(rule)))
        assert report.root == fixture_path(name)
      end,
      max_concurrency: 8,
      timeout: 10_000
    )
    |> Enum.each(fn {:ok, _} -> :ok end)

    for mod <- [FindingLog, Fingerprint, MetaLog, Sobelow.Scanner, Sobelow.VersionCheck] do
      refute Code.ensure_loaded?(mod)
      refute Process.whereis(mod)
    end

    assert original_env == Map.new(Application.get_all_env(:sobelow))
    assert Scan.current() == nil
  end

  test "partial and failed scans retain evidence, honor strictness, and never halt or print" do
    temp_fixture_file("no_router", "lib/no_router.ex", "def broken(")
    root = fixture_path("no_router")

    assert capture_io(:stderr, fn ->
             assert capture_io(fn ->
                      assert {:ok, %{status: :failed, exit_status: 2}} =
                               Sobelow.scan(root: root, strict: true)

                      temp_fixture_file(
                        "no_router",
                        "lib/valid.ex",
                        "def read(p), do: File.read(p)"
                      )

                      assert {:ok, report} = Sobelow.scan(root: root, strict: true, exit: :low)
                      assert report.status == :partial
                      assert report.exit_status == 2
                      assert report.counts.unparseable == 1
                      assert [%{confidence: :low}] = report.findings

                      assert [:missing_router, :unparseable] ==
                               Enum.map(report.diagnostics, & &1.status)

                      assert {:ok, %{status: :partial, exit_status: 0}} = Sobelow.scan(root: root)
                    end) == ""
           end) == ""
  end

  test "threshold changes presentation independently of the CI decision" do
    temp_fixture_file("no_router", "lib/example.ex", "def read(p), do: File.read(p)")
    opts = [root: fixture_path("no_router"), threshold: :high, only: ["Traversal"]]
    assert {:ok, report} = Sobelow.scan([exit: :low] ++ opts)
    assert [%{confidence: :low}] = report.findings
    assert Report.visible(report) == []
    assert report.exit_status == 1
    assert {:ok, %{exit_status: 0}} = Sobelow.scan([exit: :medium] ++ opts)
    assert {:ok, %{exit_status: 1}} = Sobelow.scan(root: fixture_path("basic"), exit: :high)
  end

  test "empty input, absent router checks and invalid plans are distinct from a clean scan" do
    root = fixture_path("no_router")

    assert {:ok, %{status: :empty, exit_status: 2}} =
             Sobelow.scan(root: root, ignore_files: ["lib/no_router.ex"])

    assert {:ok, %{status: :empty, diagnostics: []}} =
             Sobelow.scan(root: root, router: :none, only: ["Config.CSRF"])

    for input <- [
          nil,
          [root: root, only: ["Traversal"], ignore: ["Traversal"]],
          [only: ["Misc.FilePath"]],
          [only: ["Fake"]],
          [ignore: ["Fake"]],
          [ignore_files: [""]],
          [root: "not-a-directory"],
          [root: "test/fixtures"],
          [root: root, root: root],
          [exit: "low"],
          [threshold: :none],
          [router: 4],
          [strict: 123],
          [format: "json"],
          [:invalid]
        ] do
      assert {:error, %ScanError{}} = Sobelow.scan(input)
      assert Scan.current() == nil
    end
  end

  test "a request honors both skip hashes and records inline suppression separately" do
    root = fixture_path("no_router")

    temp_fixture_file("no_router", "lib/paths.ex", """
    defmodule Paths do
      # sobelow_skip ["Traversal"]
      def annotated(p), do: File.read(p)
      def original(p), do: File.read(p)
      def legacy(p), do: File.read(p)
    end
    """)

    assert {:ok, %{findings: [_, current, old]}} = Sobelow.scan(root: root)

    file =
      temp_fixture_file(
        "no_router",
        ".sobelow-skips",
        "#{current.fingerprint}\n#{old.legacy_fingerprint}\n"
      )

    assert {:ok, report} = Sobelow.scan(root: root, skip: true, exit: :low)
    assert report.findings == []

    assert Enum.map(report.suppressed, & &1.reason) == [
             :inline,
             :fingerprint,
             :legacy_fingerprint
           ]

    assert report.exit_status == 0
    assert File.read!(file) == "#{current.fingerprint}\n#{old.legacy_fingerprint}\n"
  end

  @tag :tmp_dir
  test "unreadable skips are auxiliary and parser diagnostics do not copy project values", %{
    tmp_dir: dir
  } do
    File.cp_r!(fixture_path("basic"), dir)
    File.mkdir!(Path.join(dir, ".sobelow-skips"))
    File.write!(Path.join(dir, "config/prod.exs"), ~S|config :app, password: "CANARY_UNCLOSED|)
    File.write!(Path.join(dir, "lib/page.html.eex"), "<%= (CANARY_INVALID %>")
    assert {:ok, report} = Sobelow.scan(root: dir, skip: true)
    assert report.status == :partial
    assert report.counts.unparseable == 2
    assert Enum.any?(report.diagnostics, &(&1.status == :skip_file))
    refute inspect(report.diagnostics) =~ "CANARY"
    assert Enum.any?(report.findings, &(&1.rule == Sobelow.Traversal.SendFile))
  end

  test "invalid settings and template terms do not write diagnostics to standard IO" do
    temp_fixture_file("no_router", "lib/invalid.ex", "# sobelow_skip [bad]\ndef foo(), do: 1")

    assert capture_io(:stderr, fn ->
             {:ok, report} =
               Sobelow.scan(root: fixture_path("no_router"), skip: true, router: :none)

             assert [%{status: :invalid_directive}] = report.diagnostics
           end) == ""
  end

  test "failure isolation never stores exception payloads and restores enclosing scan state" do
    Scan.with_scan(fn ->
      table = Scan.current()

      assert Scan.protect("demo", :parse, nil, fn -> raise "failed" end) == nil
      assert [%{status: :analysis_error}] = Scan.report().diagnostics

      Scan.configure_request(%Request{})
      assert Scan.protect("demo", :parse, [], fn -> raise "CONFIDENTIAL" end) == []
      assert {:ok, _} = Sobelow.scan(root: fixture_path("basic"))
      assert Scan.current() == table
      assert [%{status: :analysis_error, message: message}] = Scan.report().diagnostics
      refute message =~ "CONFIDENTIAL"
    end)
  end
end
