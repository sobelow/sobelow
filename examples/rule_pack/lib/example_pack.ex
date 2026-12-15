defmodule ExamplePack do
  @behaviour Sobelow.RulePack

  @impl true
  def manifest do
    %{
      namespace: "ExamplePack",
      sobelow: "~> 0.19.0",
      rules: [ExamplePack.Choice, ExamplePack.Preview, ExamplePack.ReviewPipeline]
    }
  end
end

defmodule ExamplePack.Choice do
  @behaviour Sobelow.Rule

  alias Sobelow.Rule

  @impl true
  def definition do
    %{
      id: "ExamplePack/dynamic-choice",
      name: "ExamplePack.Choice",
      description: "Dynamic choice",
      help: "Report a dynamic second argument to Choice.pick/2.",
      inputs: [:function]
    }
  end

  @impl true
  def check(input) do
    input
    |> Rule.dynamic_calls(:pick, [:Choice], 1)
    |> Enum.map(fn
      %{node: {_, _, [:preview, _]}} = match -> %{match | confidence: :medium, policy: :rule}
      match -> match
    end)
  end
end

defmodule ExamplePack.Preview do
  @behaviour Sobelow.Rule

  alias Sobelow.Rule
  alias Sobelow.Rule.Input

  @impl true
  def definition do
    %{
      id: "ExamplePack/dynamic-preview",
      name: "ExamplePack.Preview",
      description: "Dynamic preview",
      help: "Report a preview expression in a controller or external template.",
      inputs: [:function, :template]
    }
  end

  @impl true
  def check(%Input{kind: :function, controller?: false}), do: []
  def check(input), do: Rule.dynamic_calls(input, :preview, nil, 0)
end

defmodule ExamplePack.ReviewPipeline do
  @behaviour Sobelow.Rule

  alias Sobelow.Rule.{Input, Match}

  @impl true
  def definition do
    %{
      id: "ExamplePack/review-pipeline",
      name: "ExamplePack.ReviewPipeline",
      description: "Review pipeline",
      help: "Identify the review pipeline.",
      inputs: [:pipeline]
    }
  end

  @impl true
  def check(%Input{ast: {:pipeline, _, [:review, _]} = node}),
    do: [%Match{node: node, confidence: :medium}]

  def check(_), do: []
end
