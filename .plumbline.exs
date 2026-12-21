[
  coverage: [threshold: 97],
  usage_rules: true,
  api: [enabled: true, required: ~w(Sobelow.Report Sobelow.Rule Sobelow.RulePack)],
  obligations: [enabled: true, required: ["scan.decision"]],
  plugins: [
    {Plumbline.Plugins.TestSuite,
     minimum: %{
       "test/e2e/rule_migration_test.exs" => %{"clean" => 1, "findings" => 1, "rendering" => 1}
     }}
  ]
]
