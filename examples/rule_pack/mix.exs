defmodule ExamplePack.MixProject do
  use Mix.Project

  def project do
    [
      app: :example_pack,
      version: "0.1.0",
      elixir: "~> 1.12",
      deps: [{:sobelow, path: "../..", runtime: true}],
      escript: [main_module: ExamplePack.Runner]
    ]
  end
end
