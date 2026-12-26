defmodule Sobelow.HEExTest do
  use ExUnit.Case, async: true
  alias Sobelow.{HEEx, Parse}

  for {kind, attribute} <- [
        {"double quoted", ~S|title=" phx-no-curly-interpolation "|},
        {"single quoted", ~S|title=' phx-no-curly-interpolation '|},
        {"attribute value after equals", ~S|title = " phx-no-curly-interpolation "|},
        {"expression", ~S|title={" phx-no-curly-interpolation "}|},
        {"expression with quotes", ~S|title={"\" phx-no-curly-interpolation \""}|},
        {"different name", ~S|data-phx-no-curly-interpolation="true"|}
      ] do
    test "#{kind} attribute content cannot disable body interpolation" do
      source = "<div #{unquote(attribute)}>{raw(@name)}</div>"
      ast = HEEx.ast(source, "attribute.heex")
      assert [raw] = Parse.get_meta_template_fun(ast).raw
      assert Parse.get_fun_line(raw) == 1
      assert Parse.get_fun_column(raw) == String.length("<div #{unquote(attribute)}>{") + 1
    end
  end

  test "only real disable attributes suppress nested body expressions" do
    source = ~S|<div title=" phx-no-curly-interpolation " phx-no-curly-interpolation>
    <span>{raw(@disabled)}</span>
    </div>
    <div title={" phx-no-curly-interpolation "}>{raw(@enabled)}</div>|

    assert [raw] =
             source
             |> HEEx.ast("attribute.heex")
             |> Parse.get_meta_template_fun()
             |> Map.fetch!(:raw)

    assert Parse.get_fun_line(raw) == 4
  end

  test "real disable attributes after expressions and across lines keep their scope" do
    source = ~S|<section title={" phx-no-curly-interpolation "}
      phx-no-curly-interpolation={false}>
      {raw(@disabled)}
      <span>{raw(@nested)}</span>
    </section>
    <span>{raw(@enabled)}</span>|

    assert [raw] =
             source
             |> HEEx.ast("attribute.heex")
             |> Parse.get_meta_template_fun()
             |> Map.fetch!(:raw)

    assert Parse.get_fun_line(raw) == 6
  end

  test "multiple attributes, quoted braces and unicode retain exact AST locations" do
    source = ~S|<div title="}" data={raw(@first)} other={raw(%{value: "}"}.value)}>
    café {raw(@second)}
    </div>|
    ast = HEEx.ast(source, "example.heex", 7)

    {_, calls} =
      Macro.prewalk(ast, [], fn
        {:raw, _, _} = node, calls -> {node, [node | calls]}
        node, calls -> {node, calls}
      end)

    assert Enum.map(Enum.reverse(calls), &{Parse.get_fun_line(&1), Parse.get_fun_column(&1)}) ==
             [{7, 22}, {7, 42}, {8, 11}]
  end

  test "inline sigils without line metadata begin on line one" do
    for {meta, columns} <- [
          {[], [2, 2]},
          {[column: 2], [2, 6]},
          {[delimiter: "\"\"\""], [5, 5]}
        ] do
      source = "{raw(@first)}\n{raw(@second)}"
      ast = {:sigil_H, meta, [{:<<>>, [indentation: 3], [source]}, []]}
      raw = Parse.get_heex_raw_funs(ast)
      assert Enum.map(raw, &Parse.get_fun_line/1) == [2, 1]
      assert Enum.map(raw, &Parse.get_fun_column/1) == columns
    end
  end

  test "grapheme columns agree in text, inside attributes, and after completed tags" do
    for text <- ["cafe\u0301", "👩\u200D💻", "🇨🇦"],
        prefix <- [
          text,
          "<p title=\"#{text}\" data=",
          "<p title=\"#{text}\">",
          "<%!-- #{text} {ignored} --%>",
          "#{text}{1}#{text}<p title=\"#{text}\" data="
        ] do
      ast = HEEx.ast("first\r\n#{prefix}{raw(@name)}>", "text.heex", 5)
      assert [raw] = Parse.get_meta_template_fun(ast).raw
      assert Parse.get_fun_line(raw) == 6
      assert Parse.get_fun_column(raw) == String.length(prefix) + 2
    end
  end

  test "HTML comments cannot disable interpolation after the comment" do
    source =
      "<!-- <div phx-no-curly-interpolation> {raw(@comment)} -->\n<span>{raw(@input)}</span>"

    assert [raw] =
             source
             |> HEEx.ast("comment.heex")
             |> Parse.get_meta_template_fun()
             |> Map.fetch!(:raw)

    assert Parse.get_fun_line(raw) == 2
    assert Parse.get_fun_column(raw) == 8
  end

  for comment <- ["# Tabs #", "# Tabs", "# {nested} #", "@name # trailing"] do
    test "a closing brace after the comment in {#{comment}} ends the interpolation" do
      source = "<div>\n  {#{unquote(comment)}}\n  <p title={@title}>{raw(@input)}</p>\n</div>"

      assert [raw] =
               source
               |> HEEx.ast("comment.heex")
               |> Parse.get_meta_template_fun()
               |> Map.fetch!(:raw)

      assert Parse.get_fun_line(raw) == 3
      assert Parse.get_fun_column(raw) == 22
    end
  end

  test "an escaped closing brace in a comment keeps the next line in the expression" do
    expression = "# escaped \\} brace\n  raw(@input)"
    source = "{#{expression}}"

    assert [raw] =
             HEEx.ast(source, "comment.heex") |> Parse.get_meta_template_fun() |> Map.fetch!(:raw)

    assert Parse.get_fun_line(raw) == 2

    # Elixir versions differ on how the starting column carries across a newline.
    assert raw == Code.string_to_quoted!(expression, column: 2, columns: true)
  end

  test "an escaped closing brace alone cannot end a comment interpolation" do
    assert_raise EEx.SyntaxError, fn -> HEEx.ast("{# escaped \\}", "comment.heex") end
  end

  for tag <- ["script", "style"] do
    test "an unterminated #{tag} leaves its remaining text uninterpreted" do
      ast = HEEx.ast("{raw(@first)}<#{unquote(tag)}>{raw(@text)}", "text.heex")
      assert [raw] = Parse.get_meta_template_fun(ast).raw
      assert Macro.to_string(raw) == "raw(@first)"
    end

    test "#{tag} text cannot be interpreted as HTML attributes or closing ancestor tags" do
      source = """
      <div>
        <#{unquote(tag)}>
          "<span data={1 +}>"
          "</div>{raw(@text)}"
        </#{unquote(tag)}>
        <span>{raw(@input)}</span>
      </div>
      """

      assert [raw] =
               source
               |> HEEx.ast("text.heex")
               |> Parse.get_meta_template_fun()
               |> Map.fetch!(:raw)

      assert Parse.get_fun_line(raw) == 6
      assert Parse.get_fun_column(raw) == 10
    end
  end

  test "many body and attribute interpolations preserve all expressions in order" do
    source =
      Enum.map_join(1..3000, "\n", fn i ->
        "<span title={raw(@value#{i})}>{raw(@body#{i})}</span>"
      end)

    ast = HEEx.ast(source, "large.heex")

    {_, calls} =
      Macro.prewalk(ast, [], fn
        {:raw, _, _} = node, calls -> {node, [node | calls]}
        node, calls -> {node, calls}
      end)

    assert length(calls) == 6000
    assert Parse.get_fun_line(hd(calls)) == 3000
    assert Parse.get_fun_line(List.last(calls)) == 1
  end
end
