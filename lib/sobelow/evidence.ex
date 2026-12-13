defmodule Sobelow.Evidence do
  @moduledoc false
  alias Sobelow.{Lexical, Registry}
  alias Sobelow.Parse.{Calls, Flow}
  alias Sobelow.XSS.{Raw, SendResp}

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
  def grade(%{attributes: %{template: _}} = finding, _, _),
    do: %{finding | evidence: :template_assignment}

  def grade(%{rule: Raw, code_flows: [_ | _]} = finding, _, _),
    do: %{finding | evidence: :event_path}

  def grade(finding, fun, meta) do
    index = finding.argument || Registry.argument(finding.rule)
    node = finding.vuln_source
    paths = Flow.for_argument(meta, index) |> Map.get(node, finding.code_flows)
    finding = %{finding | argument: index, code_flows: paths, call: Calls.describe(fun, node)}
    fixed = get_in(meta, [:argument_flows, :fixed, {index, node}])

    cond do
      is_nil(index) -> finding
      Lexical.uncertain?(node) -> %{finding | evidence: :ambiguous_owner, confidence: :low}
      paths != [] -> traced(finding)
      finding.rule == Sobelow.Misc.BinToTerm -> %{finding | evidence: :rule}
      fixed -> %{finding | confidence: :low, evidence: :literal_argument}
      match?({:defp, _, _}, fun) -> private_argument(finding)
      finding.confidence == :high -> %{finding | evidence: :parameter}
      true -> %{finding | evidence: :unresolved}
    end
  end

  # These rules can lower confidence based on response headers or safe
  # options. Preserve their decisions even when a path has been recovered.
  defp traced(%{rule: rule} = finding) when rule in [SendResp, Sobelow.Misc.BinToTerm],
    do: %{finding | evidence: :request_path}

  defp traced(finding), do: %{finding | evidence: :request_path, confidence: :high}

  defp private_argument(finding) do
    grade = if finding.confidence == :high, do: :medium, else: finding.confidence
    %{finding | confidence: grade, evidence: :unresolved}
  end
end
