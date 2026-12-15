defmodule Sobelow.Rule do
  @moduledoc """
  Experimental interface for checks supplied by a trusted `Sobelow.RulePack`.

  A rule declares its inputs and receives one parsed input at a time. Return a
  list of `Sobelow.Rule.Match` structs. Sobelow adds identities, evidence,
  suppressions and output metadata. Rule callbacks can run concurrently.
  """

  alias Sobelow.{Finding, Parse}

  defmodule Input do
    @moduledoc """
    One input to a rule. The AST is a function definition, a list of parsed
    EEx/HEEx expressions or a Phoenix `pipeline` node. The path is relative
    to the scanned application where possible. `controller?` describes the
    owning module of a function and is false for other inputs.
    """

    @enforce_keys [:kind, :ast, :path]
    defstruct [:kind, :ast, :path, controller?: false]

    @type kind :: :function | :template | :pipeline
    @type t :: %__MODULE__{
            kind: kind(),
            ast: Macro.t(),
            path: String.t(),
            controller?: boolean()
          }
  end

  defmodule Match do
    @moduledoc """
    A finding at an original AST node with source metadata. For call findings,
    provide the zero-based effective argument index to request evidence for
    that argument. `:infer` uses Sobelow's shared grading, `:ceiling` prevents
    promotion by request paths, and `:rule` keeps the rule's grade. Evidence
    for an ambiguous call owner can still lower the grade.
    """

    @enforce_keys [:node, :confidence]
    defstruct [:node, :confidence, :argument, :variable, policy: :infer]

    @type t :: %__MODULE__{
            node: Macro.t(),
            confidence: :low | :medium | :high,
            argument: non_neg_integer() | nil,
            variable: atom() | String.t() | nil,
            policy: :infer | :ceiling | :rule
          }
  end

  @typedoc "Rule metadata. Names use Namespace.Check and IDs use Namespace/stable-slug."
  @type definition :: %{
          optional(:help) => String.t(),
          name: String.t(),
          id: String.t(),
          description: String.t(),
          inputs: [Input.kind()]
        }

  @callback definition() :: definition()
  @callback check(Input.t()) :: [Match.t()]

  @doc """
  Find calls with a dynamic argument at the given zero-based index. The owner
  is a list of module segments, such as `[:Acme, :Choice]`, or `nil` for bare
  calls. The helper uses the scanner's lexical and pipe handling and supplies
  the initial confidence. Rules may adjust each returned match.
  """
  @spec dynamic_calls(Input.t(), atom(), [atom()] | nil, non_neg_integer()) :: [Match.t()]
  def dynamic_calls(%Input{} = input, name, owner, argument)
      when is_atom(name) and is_integer(argument) and argument >= 0 do
    ast = input.ast
    matches = Parse.get_fun_vars_and_meta(ast, argument, name, owner)

    Finding.init("", input.path, if(!input.controller?, do: :low))
    |> Finding.multi_from_def(ast, matches, %{}, argument)
    |> Enum.map(fn finding ->
      %Match{
        node: finding.vuln_source,
        variable: finding.vuln_variable,
        argument: argument,
        confidence: finding.confidence
      }
    end)
  end
end
