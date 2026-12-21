[
  %Plumbline.Standard.Requirement{
    id: "scan.decision",
    boundary: "Sobelow.Report",
    must: "Return a decision based on scan coverage and unsuppressed findings.",
    cases: %{
      "threshold" => "Hiding a finding leaves it eligible for the exit threshold.",
      "exact_match" => "A confidence equal to either threshold meets that threshold.",
      "partial" =>
        "Keep usable findings on partial scans. Return 2 for strict partial scans and failed scans.",
      "empty" => "Return 2 for empty input and distinguish invalid requests.",
      "suppressed" =>
        "Preserve both skip formats and inline suppression reasons without counting them against CI."
    }
  }
]
