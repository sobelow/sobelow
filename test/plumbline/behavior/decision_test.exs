defmodule Sobelow.ReportDecisionTest do
  use Sobelow.ScanCase, async: false
  import ExUnit.CaptureIO

  alias Sobelow.{Report, Scan, ScanError}

  @moduletag obligation: "scan.decision"

  @tag scenario: "partial"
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

  @tag scenario: "threshold"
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

  @tag scenario: "exact_match"
  test "an exact medium match is visible and fails only the applicable exit policy" do
    opts = [root: fixture_path("basic"), only: ["Config.HSTS"], threshold: :medium]

    for {exit, code} <- [medium: 1, high: 0] do
      assert {:ok, report} = Sobelow.scan([exit: exit] ++ opts)
      assert report.status == :complete
      assert [%{confidence: :medium}] = report.findings
      assert Report.visible(report) == report.findings
      assert report.exit_status == code
    end
  end

  @tag scenario: "empty"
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

  @tag scenario: "suppressed"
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
end
