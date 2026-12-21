defmodule Sobelow.Mixfile do
  use Mix.Project

  @source_url "https://github.com/sobelow/sobelow"
  @version "0.20.0"

  def project do
    [
      app: :sobelow,
      version: @version,
      elixir: "~> 1.12",
      elixirc_paths: elixirc_paths(Mix.env()),
      build_embedded: Mix.env() == :prod,
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      dialyzer: [plt_add_apps: [:mix, :ex_unit]],
      test_coverage: [tool: ExCoveralls],
      test_ignore_filters: [
        "test/plumbline/standard.exs",
        ~r{^test/(?:fixtures|integration|support)/},
        ~r{_helper\.exs$}
      ],
      package: package(),
      description: "Security-focused static analysis for Elixir & the Phoenix framework",
      name: "Sobelow",
      homepage_url: "https://sobelow.io",
      docs: docs(),
      aliases: aliases(),
      escript: [main_module: Mix.Tasks.Sobelow]
    ]
  end

  # Replaces the `:preferred_cli_env` project key, deprecated in Elixir 1.19.
  # Older releases simply ignore this callback; CI sets MIX_ENV explicitly, so
  # nothing depends on it there.
  def cli do
    [
      preferred_envs: [
        coveralls: :test,
        "coveralls.detail": :test,
        "coveralls.post": :test,
        "coveralls.html": :test,
        "coveralls.cobertura": :test
      ]
    ]
  end

  def application do
    [extra_applications: [:logger, :eex, :inets, :public_key]]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    # Keep a single dependency graph in mix.lock. Only the current toolchain
    # can compile Plumbline, and a production build never needs it.
    plumbline_envs = if Version.match?(System.version(), "~> 1.20"), do: [:dev, :test], else: []

    [
      # "Prod" Dependencies
      {:jason, "~> 1.0"},

      # Dev / Test Dependencies
      {:ex_doc, "~> 0.37", only: :dev},
      {:credo, "~> 1.7.19", only: [:dev, :test], runtime: false},
      {:plumbline, "== 0.9.0", only: plumbline_envs, runtime: false},
      {:excoveralls, "~> 0.18", only: :test}
    ]
  end

  defp package do
    [
      licenses: ["Apache-2.0"],
      maintainers: ["Griffin Byatt", "Holden Oullette"],
      # UsageRules syncs the rules and opt-in skill from the installed package.
      files:
        ~w(lib mix.exs .formatter.exs .formatter-legacy.exs README.md AGENT_INTEGRATION.md EDITOR.md RULE_PACKS.md CHANGELOG.md LICENSE usage-rules.md usage-rules/skills/sobelow),
      links: %{
        "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md",
        "GitHub" => @source_url
      }
    ]
  end

  defp docs do
    [
      main: "readme",
      source_url: @source_url,
      source_ref: "v#{@version}",
      extras: [
        "README.md",
        "AGENT_INTEGRATION.md",
        "EDITOR.md",
        "RULE_PACKS.md",
        "usage-rules.md",
        "CHANGELOG.md"
      ]
    ]
  end

  defp aliases do
    # Mix added formatter exclusions in Elixir 1.19.
    formatter =
      if Version.match?(System.version(), "< 1.19.0") do
        [format: ["format --dot-formatter .formatter-legacy.exs"]]
      else
        []
      end

    formatter ++
      [
        "test.all": [
          "hex.audit",
          "format --check-formatted",
          "compile --warnings-as-errors",
          "deps.unlock --check-unused",
          "credo --all --strict"
        ]
      ]
  end
end
