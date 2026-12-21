defmodule Sobelow.Finding do
  @moduledoc false

  @type confidence :: :high | :medium | :low
  @type location :: {Path.t(), non_neg_integer(), non_neg_integer(), String.t()}
  @type declaration :: {atom(), non_neg_integer()} | {String.t(), String.t()}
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

  @type t :: %__MODULE__{
          type: String.t() | nil,
          filename: Path.t() | nil,
          confidence: confidence() | false | nil,
          vuln_line_no: non_neg_integer() | nil,
          vuln_col_no: non_neg_integer() | nil,
          vuln_source: Macro.t(),
          fun_source: Macro.t(),
          fun_name: atom() | String.t(),
          fun_line_no: non_neg_integer() | String.t() | nil,
          fingerprint: String.t() | nil,
          legacy_fingerprint: String.t() | nil,
          rule: module() | nil,
          rule_id: String.t() | nil,
          argument: non_neg_integer() | nil,
          semantic_id: String.t() | nil,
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
    case Sobelow.FunctionAnalysis.confidence_aliases(fun, vuln) do
      {:ok, aliases} -> Map.get(aliases, var, var)
      :error -> uncached_confidence_variable(fun, vuln, var)
    end
  end

  defp confidence_variable(_, _, var), do: var

  defp uncached_confidence_variable({_, _, [_head, [do: body]]}, vuln, var) do
    statements =
      case body do
        {:__block__, _, list} -> list
        single -> [single]
      end

    aliases =
      Enum.reduce_while(statements, %{}, fn statement, aliases ->
        if contains_node?(statement, vuln) do
          {:halt, aliases}
        else
          {:cont, track_alias(statement, aliases)}
        end
      end)

    Map.get(aliases, var, var)
  end

  defp contains_node?(ast, node) do
    {_, found?} =
      Macro.prewalk(ast, false, fn current, found? -> {current, found? or current == node} end)

    found?
  end

  defp track_alias({:=, _, [{left, _, nil}, {right, _, nil}]}, aliases)
       when is_atom(left) and is_atom(right) do
    Map.put(aliases, left, Map.get(aliases, right, right))
  end

  defp track_alias({:=, _, [{left, _, nil}, _]}, aliases) when is_atom(left) do
    Map.delete(aliases, left)
  end

  defp track_alias(_, aliases), do: aliases

  # Public callers can still create findings from just a type string.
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
    filename = Sobelow.Scan.relative_filename(finding.filename)

    [finding.type, finding.vuln_source, filename, finding.vuln_line_no]
    |> :erlang.phash2()
    |> Integer.to_string(16)
  end

  @doc "Reproduce the original skip identifier for projects with older skip files."
  @spec legacy_fingerprint(t()) :: String.t()
  def legacy_fingerprint(%Sobelow.Finding{} = finding) do
    filename = Sobelow.Scan.relative_filename(finding.filename)

    [finding.type, finding.vuln_source, filename, finding.vuln_line_no]
    |> :erlang.term_to_binary()
    |> :erlang.md5()
    |> Base.encode16()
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
  defmacro __using__(opts) do
    quote do
      use Sobelow.Finding.Definition, unquote(opts)
    end
  end
end
