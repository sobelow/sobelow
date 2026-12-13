defmodule TraceCorpus.MixProject do
  use Mix.Project

  def project do
    [
      app: :trace_corpus,
      version: "0.1.0",
      deps: [
        {:phoenix, "~> 1.7"},
        {:phoenix_live_view, "~> 1.0"},
        {:jason, "~> 1.0"}
      ]
    ]
  end
end
