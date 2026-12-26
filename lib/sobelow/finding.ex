defmodule Sobelow.Finding do
  @moduledoc """
  One occurrence reported by a rule. `Sobelow.Report.visible/1` selects
  findings for display. A report also retains suppressed occurrences with
  their review information.

  `confidence` records the grade and `evidence` describes its basis. A rule
  that checks a particular argument can record its zero-based position and
  the paths in `code_flows` that lead to the call.

  The source fields can contain project code. Use `Sobelow.Report.render/3`
  with the `"json-v2"` format for structured output without raw source.

  The construction helpers support built-in checks. For custom rules in a
  separate package, see `Sobelow.Rule` and `Sobelow.RulePack`.
  """

  alias Sobelow.FunctionAnalysis

  @typedoc "The confidence assigned to a reported occurrence."
  @type confidence :: :high | :medium | :low

  @typedoc "A path, line, column and explanation for a single evidence step."
  @type location :: {Path.t(), non_neg_integer(), non_neg_integer(), String.t()}

  @typedoc "Function name and line, or a pair of empty strings outside a definition."
  @type declaration :: {Macro.t(), non_neg_integer()} | {String.t(), String.t()}

  @typedoc "Matched calls and variable labels, parameter names and the enclosing declaration."
  @type definition :: {[{Macro.t(), term()}], [atom()], declaration()}

  defstruct [
    :type,
    :confidence,
    :filename,
    :vuln_line_no,
    :vuln_col_no,
    :vuln_variable,
    :vuln_source,
    :fun_name,
    :fun_line_no,
    :fun_source,
    :fingerprint,
    :legacy_fingerprint,
    :rule,
    :rule_id,
    :argument,
    :evidence,
    :call,
    :scope,
    :semantic_id,
    :identity_variable,
    :path,
    :suppression,
    attributes: %{},
    code_flows: []
  ]

  @typedoc "A finding under construction or as returned in a completed report."
  @type t :: %__MODULE__{
          type: String.t() | nil,
          filename: Path.t() | nil,
          confidence: confidence() | false | nil,
          vuln_line_no: non_neg_integer() | nil,
          vuln_col_no: non_neg_integer() | nil,
          vuln_variable: Macro.t(),
          vuln_source: Macro.t(),
          fun_source: Macro.t(),
          fun_name: Macro.t(),
          fun_line_no: non_neg_integer() | String.t() | nil,
          fingerprint: String.t() | nil,
          legacy_fingerprint: String.t() | nil,
          rule: module() | nil,
          rule_id: String.t() | nil,
          argument: non_neg_integer() | nil,
          evidence: atom(),
          call: map() | nil,
          scope: map() | nil,
          semantic_id: String.t() | nil,
          identity_variable: String.t() | nil,
          path: Path.t() | nil,
          suppression: :inline | :fingerprint | :legacy_fingerprint | nil,
          attributes: map(),
          code_flows: [[location()]]
        }

  @doc "Start a finding. Leave confidence unset to grade each matched argument separately."
  @spec init(String.t(), Path.t(), confidence() | false | nil) :: t()
  def init(type, filename, confidence \\ nil) do
    %Sobelow.Finding{
      type: type,
      filename: filename,
      confidence: confidence
    }
  end

  @doc "Grade each matched call in controllers and start other findings at low confidence."
  @spec from_function(String.t(), map(), Macro.t(), (Macro.t() -> definition())) :: [t()]
  def from_function(type, meta_file, fun, parse) do
    confidence = if !meta_file.controller?, do: :low

    init(type, meta_file.filename, confidence)
    |> multi_from_def(fun, parse.(fun))
  end

  @doc "Lower high confidence to medium and all other grades to low."
  @spec lower_confidence(t()) :: t()
  def lower_confidence(%Sobelow.Finding{} = finding) do
    confidence = if finding.confidence == :high, do: :medium, else: :low
    %{finding | confidence: confidence}
  end

  @doc """
  Build one finding per call, retaining the original expression and any argument-specific
  trace.
  """
  @spec multi_from_def(t(), Macro.t(), definition(), map(), non_neg_integer() | nil) :: [t()]
  def multi_from_def(
        %Sobelow.Finding{} = finding,
        fun,
        {vulns, params, {fun_name, fun_line_no}},
        flows_by_call \\ %{},
        argument \\ nil
      ) do
    finding = %{finding | fun_name: fun_name, fun_line_no: fun_line_no, fun_source: fun}

    Enum.map(vulns, fn {vuln, var} ->
      %{
        finding
        | vuln_variable: var,
          vuln_source: vuln,
          vuln_line_no: Sobelow.Parse.get_fun_line(vuln),
          vuln_col_no: Sobelow.Parse.get_fun_column(vuln),
          argument: argument,
          code_flows: Map.get(flows_by_call, vuln, []),
          confidence:
            if(Sobelow.Lexical.uncertain?(vuln),
              do: :low,
              else:
                Sobelow.Print.get_sev(
                  params,
                  if(finding.confidence in [nil, false],
                    do: confidence_variable(fun, vuln, var),
                    else: var
                  ),
                  finding.confidence
                )
            )
      }
      |> normalize()
    end)
  end

  @doc "Pair a trace message with the source file and the node's line and column."
  @spec flow_location(Path.t(), Macro.t(), String.t()) :: location()
  def flow_location(filename, node, message) do
    {filename, Sobelow.Parse.get_fun_line(node), Sobelow.Parse.get_fun_column(node), message}
  end

  # Follow only direct, top-level variable aliases before this sink. This can
  # recover confidence through `local = param` without guessing across branches
  # or function calls. The reported variable and fingerprint stay unchanged.
  defp confidence_variable(fun, vuln, vars) when is_list(vars) do
    Enum.map(vars, &confidence_variable(fun, vuln, &1))
  end

  defp confidence_variable({_, _, [_head, [do: _body]]} = fun, vuln, var) when is_atom(var) do
    case FunctionAnalysis.confidence_aliases(fun, vuln) do
      {:ok, aliases} -> Map.get(aliases, var, var)
      :error -> uncached_confidence_variable(fun, vuln, var)
    end
  end

  defp confidence_variable(_, _, var), do: var

  defp uncached_confidence_variable({_, _, [_head, [do: body]]}, vuln, var) do
    aliases =
      Enum.reduce_while(FunctionAnalysis.statements(body), %{}, fn statement, aliases ->
        if contains_node?(statement, vuln) do
          {:halt, aliases}
        else
          {:cont, FunctionAnalysis.track_alias(statement, aliases)}
        end
      end)

    Map.get(aliases, var, var)
  end

  defp contains_node?(ast, node) do
    {_, found?} =
      Macro.prewalk(ast, false, fn current, found? -> {current, found? or current == node} end)

    found?
  end

  @doc "Resolve the rule, falling back to the historical type prefix for older callers."
  @spec rule_module(t()) :: module() | nil
  def rule_module(%{rule: nil, type: type}) when is_binary(type) do
    type |> String.split(":", parts: 2) |> hd() |> Sobelow.get_mod()
  end

  def rule_module(finding), do: finding.rule

  @doc "Use the rule pack identifier when supplied, otherwise ask the built-in rule for its ID."
  @spec rule_id(t()) :: String.t()
  def rule_id(%{rule_id: id}) when is_binary(id), do: id
  def rule_id(%{rule: rule}), do: rule.id()

  @doc "Attach the resolved rule and both generations of skip fingerprints."
  @spec fetch_fingerprint(t()) :: t()
  def fetch_fingerprint(%Sobelow.Finding{} = finding) do
    %{
      finding
      | rule: rule_module(finding),
        fingerprint: fingerprint(finding),
        legacy_fingerprint: legacy_fingerprint(finding)
    }
  end

  @doc """
  Hash the finding type, original source node, relative path and line for current skip files.
  """
  @spec fingerprint(t()) :: String.t()
  def fingerprint(%Sobelow.Finding{} = finding) do
    finding
    |> fingerprint_fields()
    |> :erlang.phash2()
    |> Integer.to_string(16)
  end

  @doc "Reproduce the original skip identifier for projects with older skip files."
  @spec legacy_fingerprint(t()) :: String.t()
  def legacy_fingerprint(%Sobelow.Finding{} = finding) do
    finding
    |> fingerprint_fields()
    |> :erlang.term_to_binary()
    |> :erlang.md5()
    |> Base.encode16()
  end

  @spec fingerprint_fields(t()) :: [term()]
  defp fingerprint_fields(finding) do
    filename = Sobelow.Scan.relative_filename(finding.filename)
    source = Sobelow.HEEx.fingerprint_source(finding.vuln_source)
    [finding.type, source, filename, finding.vuln_line_no]
  end

  defp normalize(%Sobelow.Finding{vuln_variable: vars} = finding) when is_list(vars) do
    var = if length(vars) > 1, do: Enum.join(vars, " and "), else: hd(vars)

    %{finding | vuln_variable: var} |> normalize()
  end

  defp normalize(%Sobelow.Finding{fun_source: fun} = finding) when is_list(fun) do
    %{finding | fun_source: List.first(fun)} |> normalize()
  end

  defp normalize(finding), do: finding

  # Preserve the original entry point for external checks. Built-in checks
  # depend only on the definition macro at compile time.
  @doc "Define the rule metadata helpers for a check with a UID, finding type and module help."
  @spec __using__(Macro.t()) :: Macro.t()
  defmacro __using__(opts) do
    quote do
      use Sobelow.Finding.Definition, unquote(opts)
    end
  end
end
