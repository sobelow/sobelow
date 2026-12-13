defmodule Sobelow.Program.Script do
  @moduledoc false

  # Analyze executable script expressions in their original order and scope.
  # Remove definitions already scheduled separately and quoted syntax. The
  # temporary definition lets the same rule API consume script expressions.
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

    case body do
      nil ->
        []

      {} ->
        []

      body ->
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
    end
  end

  def original(finding, %{script: body}) do
    %{finding | fun_source: body, fun_name: "", fun_line_no: nil}
  end

  def original(finding, _meta), do: finding
end
