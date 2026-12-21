defmodule Sobelow.Evidence do
  @moduledoc false
  alias Sobelow.{Lexical, Registry}
  alias Sobelow.Parse.{Calls, Flow}

  @doc "Classify the initial evidence by the rule's registered input."
  @spec basis(module()) :: :dependency_version | :template_expression | :rule | :configuration
  def basis(rule) do
    case Registry.input(rule) do
      :dependency -> :dependency_version
      :render -> :template_expression
      :function -> :rule
      _ -> :configuration
    end
  end

  # A render assignment is a useful link, but is not itself proof that the
  # value originated at a request. Keep that separate from request paths.
  @doc "Attach argument paths and apply the rule’s confidence policy to the available evidence."
  @spec grade(Sobelow.Finding.t(), Macro.t(), map(), :infer | :ceiling | :rule | nil) ::
          Sobelow.Finding.t()
  def grade(finding, fun, meta, policy \\ nil)

  def grade(%{attributes: %{template: _}} = finding, _, _, _),
    do: %{finding | evidence: :template_assignment}

  def grade(finding, fun, meta, policy) do
    index = finding.argument || Registry.argument(finding.rule)
    node = finding.vuln_source
    paths = Flow.for_argument(meta, index) |> Map.get(node, finding.code_flows)
    finding = %{finding | argument: index, code_flows: paths, call: Calls.describe(fun, node)}
    fixed = get_in(meta, [:argument_flows, :fixed, {index, node}])
    policy = policy || finding.rule.confidence_policy(finding)

    cond do
      finding.evidence == :event_path and paths != [] ->
        finding

      is_nil(index) ->
        finding

      Lexical.uncertain?(node) ->
        %{finding | evidence: :ambiguous_owner, confidence: :low}

      get_in(meta, [:argument_flows, :url_only, {index, node}]) ->
        url_evidence(finding, fun, policy)

      paths != [] ->
        traced(finding, policy)

      policy == :rule ->
        %{finding | evidence: :rule}

      fixed ->
        %{finding | confidence: :low, evidence: :literal_argument}

      match?({:defp, _, _}, fun) ->
        private_argument(finding)

      finding.confidence == :high ->
        %{finding | evidence: :parameter}

      true ->
        %{finding | evidence: :unresolved}
    end
  end

  # URL-only paths must preserve the grade the argument had without a
  # path, including the private-parameter adjustment.
  defp url_evidence(finding, {:defp, _, _}, policy) when policy != :rule,
    do: finding |> private_argument() |> traced(:ceiling)

  defp url_evidence(finding, _, _), do: traced(finding, :ceiling)

  # Keep the proof even when an individual result has a confidence ceiling
  # or its rule grades something independent of provenance.
  defp traced(finding, :infer), do: %{finding | evidence: :request_path, confidence: :high}

  defp traced(finding, policy) when policy in [:rule, :ceiling],
    do: %{finding | evidence: :request_path}

  defp private_argument(finding) do
    grade = if finding.confidence == :high, do: :medium, else: finding.confidence
    %{finding | confidence: grade, evidence: :unresolved}
  end
end
