defmodule Sobelow.RuleRunner do
  @moduledoc false

  alias Sobelow.{Config, Evidence, Finding, Identity, Parse, Scan, Utils}
  alias Sobelow.Parse.Variables
  alias Sobelow.Program.Script
  alias Sobelow.Rule.{Input, Match}
  alias Sobelow.RulePack.Registry

  @doc "Group selected external rules by the input kinds available in this project."
  @spec plan([Registry.rule()], Sobelow.Program.t(), Sobelow.Workspace.kind()) ::
          {[Registry.rule()], %{optional(Input.kind()) => [Registry.rule()]}}
  def plan(rules, program, kind) do
    available =
      case {kind, program.routers} do
        {:shared, _} -> []
        {_, []} -> [:function, :template]
        _ -> [:function, :template, :pipeline]
      end

    rules = Enum.filter(rules, &Enum.any?(&1.inputs, fn input -> input in available end))

    by_input =
      Map.new(available, fn input -> {input, Enum.filter(rules, &(input in &1.inputs))} end)

    {rules, by_input}
  end

  @doc "Run function rules and attach the declaration, scope and graded argument evidence."
  @spec functions([Registry.rule()], Macro.t(), map(), Path.t(), map() | nil, [String.t()]) :: [
          Sobelow.Finding.t()
        ]
  def functions([], _fun, _meta, _root, _scope, _skips), do: []

  def functions(rules, fun, meta, root, scope, skips) do
    input = input(:function, fun, meta.filename, root, meta.controller?)

    invoke(rules, input, meta.filename, skips, fn finding, match ->
      {_, {name, line}} = Variables.get_fun_declaration(fun)
      finding = %{finding | scope: scope, fun_name: name, fun_line_no: line, fun_source: fun}

      finding =
        if is_integer(match.argument),
          do: Evidence.grade(finding, fun, meta, match.policy),
          else: finding

      Script.original(finding, meta)
    end)
  end

  @doc "Apply template rules to a successfully parsed template."
  @spec templates([Registry.rule()], map(), Path.t()) :: [Sobelow.Finding.t()]
  def templates([], _meta, _root), do: []
  def templates(_rules, %{ast: [{}]}, _root), do: []

  def templates(rules, meta, root) do
    input = input(:template, meta.ast, meta.filename, root, false)
    invoke(rules, input, meta.filename, [], fn finding, _ -> finding end)
  end

  @doc "Run pipeline rules on router declarations with their associated skip directives."
  @spec pipelines([Registry.rule()], [Path.t()], Path.t()) :: [Sobelow.Finding.t()]
  def pipelines([], _routers, _root), do: []

  def pipelines(rules, routers, root) do
    Enum.flat_map(routers, fn file ->
      case Parse.ast(file) do
        {} ->
          []

        _ ->
          filename = Utils.normalize_path(file)

          case Config.get_pipelines_with_skips(file) do
            [] ->
              Enum.each(rules, fn _ -> Scan.checked() end)
              []

            pipelines ->
              Enum.flat_map(pipelines, fn {{:pipeline, _, [name, _]} = node, skips} ->
                input = input(:pipeline, node, filename, root, false)

                invoke(rules, input, filename, skips, fn finding, _ ->
                  %{finding | attributes: if(is_atom(name), do: %{pipeline: name}, else: %{})}
                end)
              end)
          end
      end
    end)
  end

  defp input(kind, ast, filename, root, controller?) do
    %Input{
      kind: kind,
      ast: ast,
      path: Identity.relative(filename, root),
      controller?: controller?
    }
  end

  defp invoke(rules, input, filename, skips, prepare) do
    Enum.flat_map(rules, &run(&1, input, filename, skips, prepare))
  end

  defp run(rule, input, filename, skips, prepare) do
    matches = rule.module.check(input)

    unless is_list(matches), do: raise(ArgumentError, "Expected a list of matches")

    suppression = if Enum.any?(skips, &Registry.known?([rule], &1)), do: :inline

    results =
      Enum.map(matches, fn match ->
        match
        |> finding(rule, input.kind, filename, suppression)
        |> prepare.(match)
        |> Finding.fetch_fingerprint()
      end)

    Scan.checked()
    results
  rescue
    _ -> failed(rule, input.path)
  catch
    _, _ -> failed(rule, input.path)
  end

  defp finding(%Match{node: {_, metadata, _} = node} = match, rule, kind, filename, suppression)
       when is_list(metadata) and match.confidence in [:low, :medium, :high] and
              match.policy in [:infer, :ceiling, :rule] and
              (is_nil(match.argument) or (is_integer(match.argument) and match.argument >= 0)) and
              (is_atom(match.variable) or is_binary(match.variable)) do
    line = Parse.get_fun_line(node)
    column = Parse.get_fun_column(node)

    unless Macro.validate(node) == :ok and is_integer(line) and line > 0 and
             is_integer(column) and column >= 0 and
             (not is_binary(match.variable) or String.valid?(match.variable)) do
      raise ArgumentError, "Expected a located match"
    end

    %Finding{
      type: rule.name <> ": " <> rule.description,
      rule: rule.module,
      rule_id: rule.id,
      filename: filename,
      confidence: match.confidence,
      vuln_source: node,
      vuln_variable: match.variable,
      vuln_line_no: line,
      vuln_col_no: column,
      argument: match.argument,
      suppression: suppression,
      evidence: basis(kind)
    }
  end

  defp basis(:function), do: :rule
  defp basis(:template), do: :template_expression
  defp basis(:pipeline), do: :configuration

  defp failed(rule, path) do
    Scan.diagnostic(%{
      file: Path.expand(path, Utils.get_root()),
      status: :analysis_error,
      rule_id: rule.id,
      message: "Custom rule #{rule.name} failed"
    })

    []
  end
end
