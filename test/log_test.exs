defmodule SobelowTest.LogTest do
  use Sobelow.CoverageCase, async: false

  test "log_finding/2 preserves caller-supplied JSON fields" do
    output =
      Jason.decode!("""
      {
        "findings": {
          "high_confidence": [
            {
              "file": "file.ex",
              "line": 1,
              "type": "N/A",
              "variable": "var"
            }
          ],
          "low_confidence": [],
          "medium_confidence": []
        },
        "sobelow_version": "1.0.0",
        "total_findings": 1
      }
      """)

    finding = [
      type: "N/A",
      file: "file.ex",
      line: 1,
      variable: "var"
    ]

    Sobelow.log_finding(finding, %Sobelow.Finding{
      type: "Some check",
      confidence: :high,
      vuln_line_no: 1
    })

    assert Jason.decode!(FindingLog.json("1.0.0")) == output
  end
end
