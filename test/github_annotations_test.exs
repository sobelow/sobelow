defmodule Sobelow.GithubAnnotationsTest do
  use Sobelow.CoverageCase, async: false

  defp finding(overrides) do
    struct!(
      Finding,
      Keyword.merge(
        [
          type: "Traversal.SendFile: Directory Traversal in `send_file`",
          confidence: :high,
          filename: "lib/controller.ex",
          vuln_line_no: 3,
          vuln_col_no: 7,
          fingerprint: "test"
        ],
        overrides
      )
    )
  end

  test "escapes properties and messages without injecting additional commands" do
    row =
      finding(filename: "lib/a%,:\r\n_controller.ex", type: "Review: %\r\n::error::unexpected")

    assert render_findings([row], "github") ==
             "::warning file=lib/a%25%2C%3A%0D%0A_controller.ex,line=3,endLine=3,col=7::" <>
               "Sobelow: Review: %25%0D%0A::error::unexpected (high confidence)"
  end

  test "unknown locations use positive defaults and absent filenames are omitted" do
    for value <- [nil, 0, -1, "3"] do
      row = finding(filename: nil, vuln_line_no: value, vuln_col_no: value)

      assert render_findings([row], "github") ==
               "::warning line=1,endLine=1,col=1::" <>
                 "Sobelow: Traversal.SendFile: Directory Traversal in `send_file` (high confidence)"
    end
  end

  test "empty reports have no output" do
    assert render_findings([], "github") == nil
  end

  test "findings are ordered by location across confidence levels" do
    rows = [
      finding(filename: "lib/z.ex", confidence: :high),
      finding(filename: "lib/a.ex", confidence: :low)
    ]

    [first, second] = render_findings(rows, "github") |> String.split("\n")

    assert first =~ "file=lib/a.ex"
    assert first =~ "(low confidence)"
    assert second =~ "file=lib/z.ex"
    assert second =~ "(high confidence)"
  end

  test "rendering preserves original sources, filenames and both fingerprints" do
    finding = Finding.init("XSS.Raw: XSS", "lib/page.ex", :medium)
    source = quoted("def show(body), do: raw(body)")
    finding = %{finding | fun_source: source, vuln_source: source, vuln_line_no: 4}
    result = Finding.fetch_fingerprint(finding)
    assert render_findings([result], "github") =~ "file=lib/page.ex,line=4"
    assert %Finding{fun_source: ^source, fingerprint: hash, legacy_fingerprint: legacy} = result
    assert hash == Finding.fingerprint(finding)
    assert legacy == Finding.legacy_fingerprint(finding)
  end

  test "unspecified workspace uses paths relative to the current directory" do
    row = finding(filename: Path.expand("lib/controller.ex"))
    assert render_findings([row], "github") =~ "file=lib/controller.ex,"
  end

  test "files outside the workspace retain an absolute location" do
    workspace = Path.join(File.cwd!(), "nested")
    filename = Path.expand("lib/controller.ex")

    assert render_findings([finding(filename: filename)], "github", github_workspace: workspace) =~
             "file=#{filename},"
  end

  test "a scan root is matched on complete path segments" do
    row = finding(filename: "application/lib/controller.ex")
    assert render_findings([row], "github", root: "app") =~ "file=application/lib/controller.ex,"
  end
end
