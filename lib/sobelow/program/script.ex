defmodule Sobelow.Program.Script do
  @moduledoc false

  # Analyze executable script expressions in their original order and scope.
  # Remove definitions already scheduled separately and quoted syntax. The
  # temporary definition lets the same rule API consume script expressions.
  @doc """
  Wrap executable top-level expressions as one definition, omitting quoted code and nested
  definitions.
  """
  @spec contexts(Macro.t(), map()) :: [map()]
  def contexts(ast, calls) do
    body =
      Macro.prewalk(ast, fn
        {form, _, _}
        when form in [
               :defmodule,
               :defprotocol,
               :defimpl,
               :def,
               :defp,
               :defmacro,
               :defmacrop,
               :quote
             ] ->
          nil

        node ->
          node
      end)

    if executable?(body) do
      wrapper = {:def, [], [{:__sobelow_script__, [line: 1], []}, [do: body]]}

      [
        %{
          functions: [{wrapper, calls}],
          script: body,
          controller?: false,
          imports_ecto_sql?: false,
          ecto_repo?: false
        }
      ]
    else
      []
    end
  end

  defp executable?({:__block__, _, nodes}) when is_list(nodes),
    do: Enum.any?(nodes, &executable?/1)

  defp executable?(node), do: node not in [nil, {}]

  @doc """
  Restore the original script body and remove the temporary function label from a finding.
  """
  @spec original(Sobelow.Finding.t(), map()) :: Sobelow.Finding.t()
  def original(finding, %{script: body}) do
    %{finding | fun_source: body, fun_name: "", fun_line_no: nil}
  end

  def original(finding, _meta), do: finding
end
