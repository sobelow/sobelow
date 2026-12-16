defmodule Sample.MixProject do
  use Mix.Project

  def project do
    [
      app: :sample,
      version: "0.1.0",
      elixir: "~> 1.15",
      test_pattern: "*_cases.exs",
      test_load_filters: [~r/_cases[.]exs$/],
      deps: [{:phoenix, "~> 1.8.19"}]
    ]
  end
end
