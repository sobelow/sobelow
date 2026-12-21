defmodule Sobelow.EngineTest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO
  alias Sobelow.{FindingLog, Fingerprint, MetaLog, Report, Request, Scan}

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
