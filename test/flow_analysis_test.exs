defmodule Sobelow.FlowAnalysisTest do
  use ExUnit.Case, async: true

  alias Sobelow.Lexical
  alias Sobelow.Parse.Flow.{Choices, Eval, Limits, LiveView, Pattern, Value}
  alias Sobelow.Parse.Flow

  defp ast(source), do: Code.string_to_quoted!(source, columns: true)

  defp evaluate(source) do
    state = %{flows: %{}, fuel: 256}
    fun = %{file: "flow.ex", module: [:Example], name: :show, arity: 2}

    ctx = %{
      fun: fun,
      functions: %{},
      url?: false,
      stack: [],
      source: Eval.site(fun, ast("input"), "request")
    }

    env = %{input: {[], Value.input()}}

    {result, _, state} = Eval.eval(ast(source), env, ctx, state)
    {result, state.flows}
  end

  defp result(source), do: elem(evaluate(source), 0)

  @take {"flow.ex", 1, 3, "Map.take/2 keeps field"}
  @drop {"flow.ex", 2, 3, "Map.drop/2 keeps field"}

  test "a selected request key can still be absent, but an excluded key must be absent" do
    [shape] = selected = Value.filter_fields(Value.input(), :take, [:name, "name", 1], @take)
    key = Value.literal(:name)
    default = Value.literal("fallback")
    name = Value.field(selected, :name)
    assert [[{_, _, _, "Map.take/2 keeps field :name"}]] = Value.trails(name)
    assert Value.map_call(:get, [selected, key, default]) == name ++ default
    assert Value.map_call(:fetch!, [selected, key]) == name
    assert [ok, error] = Value.map_call(:fetch, [selected, key])
    assert Value.field([ok], 1) == name
    assert [error] == Value.literal(:error)
    assert Value.known?(shape, ast("%{name: _}")) == :maybe

    {present, absent} = Value.split(selected, ast("%{name: _}"))
    assert Value.map_call(:get, [present, key, default]) == name
    assert Value.map_call(:get, [absent, key, default]) == default
    assert Value.map_call(:fetch!, [absent, key]) == []
    assert Value.map_call(:fetch, [absent, key]) == [error]
    assert Value.known?(shape, ast("%{other: _}")) == :no
    assert Value.map_call(:get, [selected, Value.literal(1.0), default]) == default

    assert Value.map_call(:get, [Value.filter_fields(selected, :take, [], @take), key, default]) ==
             default

    assert Value.map_call(:get, [Value.put(selected, :name, default), key, name]) == default
    assert Value.filter_fields(Value.literal(nil), :take, [:name], @take) == []

    assert Value.filter_fields(selected, :take, [:name, ast("dynamic()")], @take) ==
             Value.unknown()
  end

  test "drop masks implicit request keys until a write, including through another filter" do
    input = Value.input({"flow.ex", 1, 1, "params"})
    dropped = Value.filter_fields(input, :drop, ["path"], @drop)
    selected = Value.filter_fields(input, :take, ["path", "title"], @take)
    key = Value.literal("path")
    fixed = Value.literal("index")

    for rows <- [
          dropped,
          Value.filter_fields(dropped, :take, ["path", "title"], @take),
          Value.filter_fields(dropped, :drop, ["other"], @drop),
          Value.filter_fields(selected, :drop, ["path"], @drop)
        ] do
      assert Value.map_call(:get, [rows, key, fixed]) == fixed
      assert Value.map_call(:fetch!, [rows, key]) == []
      assert Value.map_call(:fetch, [rows, key]) == Value.literal(:error)
      assert Value.split(rows, ast(~s|%{"path" => _}|)) == {[], rows}
      assert Value.map_call(:get, [Value.put(rows, "path", input), key]) == input
      assert [steps] = rows |> Value.field("title") |> Value.trails()
      assert List.last(steps) == {"flow.ex", 1, 1, ~s|params["title"]|}
      assert Enum.all?(steps, &(elem(&1, 3) =~ "title"))

      {found, missing} = Value.split(rows, ast(~s|%{"title" => _}|))
      title = Value.literal("title")
      assert Value.map_call(:get, [found, title, fixed]) == Value.field(rows, "title")
      assert Value.map_call(:get, [missing, title, fixed]) == fixed
    end
  end

  test "filtering wide alternatives retains nested payloads only with their own tag" do
    choices =
      for i <- 1..12 do
        payload = if i == 11, do: Value.input(), else: Value.literal("fixed")
        data = Value.aggregate(:map, path: payload)
        Value.aggregate(:map, id: Value.literal(i), data: data, other: Value.input())
      end
      |> Value.union()
      |> Value.filter_fields(:take, [:id, :data], @take)

    assert Value.map_call(:fetch!, [choices, Value.literal(:other)]) == []
    {matched, rest} = Value.split(choices, ast("%{id: 11}"))
    path = fn rows -> rows |> Value.field(:data) |> Value.field(:path) end
    assert [[{_, _, _, "Map.take/2 keeps field :data"}]] = Value.trails(path.(matched))
    assert path.(rest) == Value.literal("fixed")
  end

  test "a match on an unmodeled map excludes the request default from the successful branch" do
    rows = Value.filter_fields(Value.unknown(), :drop, [:other], @drop)
    {present, absent} = Value.split(rows, ast("%{path: _}"))
    args = [Value.literal(:path), Value.input()]
    assert Value.map_call(:get, [present | args]) == Value.unknown()
    assert Value.map_call(:get, [absent | args]) == Value.input()
    assert Value.known?(hd(rows), ast("%{other: _}")) == :no
  end

  test "losing a field at the depth bound proves neither an input nor a fixed default" do
    depth = Limits.bound(:field_depth)

    for {op, site} <- [take: @take, drop: @drop] do
      fields = Value.filter_fields(Value.input(), op, [:path], site)
      wrapped = Enum.reduce(1..depth, fields, fn _, row -> Value.aggregate(:map, child: row) end)
      selected = Enum.reduce(1..depth, wrapped, fn _, row -> Value.field(row, :child) end)
      fixed = Value.literal("index")

      assert Value.map_call(:get, [selected, Value.literal(:path), fixed]) ==
               Value.unknown() ++ fixed
    end
  end

  test "independent map fields retain their own alternatives without multiplying shapes" do
    choice = Value.union([Value.literal(:a), Value.literal(:b)])
    request = Value.union([Value.input(), Value.literal(:other)])

    maps =
      Value.aggregate(:map, a: choice, b: choice, c: choice, d: choice, e: request)
      |> Value.step(:site)

    assert length(maps) <= 8
    assert Value.field(maps, :d) == choice
    assert Value.field(maps, :e) == Value.step(request, :site)
    assert maps |> Value.put(:e, Value.literal(0)) |> Value.field(:e) == Value.literal(0)
    assert Value.known?(hd(maps), ast("%{d: :c}")) == :no
    assert Value.known?(hd(maps), ast("%{d: :a}")) == :maybe
    assert Value.known?(hd(maps), ast("%{d: any}")) == :yes

    nested = Value.aggregate(:map, inner: maps)
    assert nested |> Value.field(:inner) |> Value.field(:e) == Value.step(request, :site)
    assert Value.map_call(:fetch!, [maps, Value.literal(:d)]) == choice
  end

  test "independent structured fields preserve whole choices on projection and replacement" do
    first = Value.aggregate({:tuple, 2}, [{0, Value.literal(:ok)}, {1, Value.input()}])
    second = Value.aggregate({:tuple, 2}, [{0, Value.literal(:skip)}, {1, Value.literal(0)}])
    variants = Value.union([first, second])
    map = Value.aggregate(:map, for(key <- 1..16, do: {key, variants}))

    assert length(map) <= 8
    assert Value.field(map, 16) == variants
    assert Value.map_call(:get, [map, Value.literal(12)]) == variants
    assert map |> Value.step(:site) |> Value.field(9) == Value.step(variants, :site)

    replacement = Value.map_call(:put, [map, Value.literal(16), Value.literal(:gone)])
    assert Value.field(replacement, 16) == Value.literal(:gone)
    assert Value.field(replacement, 15) == variants
    assert Value.put(map, 1, []) == []
    assert Value.put([], 1, variants) == []
  end

  test "a nested tag selects only its payload and leaves the other row for the next arm" do
    code = """
    store = %{item: if(input, do: {:ok, "fixed"}, else: {:skip, input})}
    """

    for source <- [
          "case store do %{item: {:ok, v}} -> v; _ -> 0 end",
          "case store do %{item: {:skip, _}} -> 0; %{item: {_, v}} -> v end",
          "case store do %{item: {:skip, _}} -> 0; other -> {_, v} = other.item; v end",
          "case store do %{item: {:ok, _}} -> 1; %{item: {:skip, _}} -> 2; _ -> input end",
          "case store do %{item: {:ok, _}} = s -> {_, v} = s.item; v; _ -> 0 end",
          "case store do %{item: {:ok, v}} when is_binary(v) -> v; _ -> 0 end",
          "with %{item: {:ok, v}} <- store, do: v, else: (_ -> 0)",
          "%{item: {:ok, v}} = store\nv"
        ] do
      assert Value.trails(result(code <> source)) == [], source
    end

    assert result(code <> "case store do %{item: {:skip, v}} -> v; _ -> 0 end")
           |> Value.trails() != []

    assert result(code <> "with %{item: {:skip, v}} <- store, do: v, else: (_ -> 0)")
           |> Value.trails() != []
  end

  test "a partial multi-key match preserves the rejected combinations in order" do
    input = Value.union([Value.literal(true), Value.literal(false)])
    record = Value.aggregate(:map, a: input, b: input)
    {matched, rest} = Value.split(record, ast("%{a: true, b: false}"))
    assert Value.field(matched, :a) == Value.literal(true)
    assert Value.field(matched, :b) == Value.literal(false)

    for a <- [true, false], b <- [true, false] do
      pattern = ast("%{a: #{a}, b: #{b}}")
      {accepted, _} = Value.split(rest, pattern)
      assert Enum.empty?(accepted) == (a and not b)
    end
  end

  test "wide scalar choices still occupy one field apiece" do
    choice = Value.union([Value.input(), Value.literal(nil)])
    fields = Value.aggregate(:map, for(key <- 1..100, do: {key, choice}))
    assert Value.field(fields, 1) == choice
    assert Value.field(fields, 100) == choice
  end

  test "a table of distinct atom tags preserves truth, literal matches and missing branches" do
    entries = Enum.map_join(1..12, "\n", &~s("#{&1}" -> :option_#{&1}))
    test = "tag = case input do\n#{entries}\n_ -> false\nend\n"
    assert result(test <> "if tag, do: input, else: nil") |> Value.trails() != []
    assert result(test <> "if tag, do: nil, else: input") |> Value.trails() != []
    assert result(test <> "tag || input") |> Value.trails() != []

    assert result(test <> "case tag do :option_11 -> input; _ -> :fixed end") |> Value.trails() !=
             []

    assert result(test <> "case tag do :absent -> input; _ -> :fixed end") ==
             Value.literal(:fixed)
  end

  test "wide records use smaller tables and preserve order through a second join" do
    base = Value.aggregate(:map, for(i <- 1..20, do: {i, Value.input()}))
    records = Enum.map(1..12, &Value.put(base, :id, Value.literal(&1)))
    rows = Value.union(records)
    assert length(rows) <= Limits.bound(:variants)
    assert Choices.expand(rows) == Enum.concat(records)
    assert Value.union([rows, rows]) == rows

    {matching, _} = Value.split(Value.step(rows, :site), ast("%{id: 11}"))
    assert Value.field(matching, :id) == Value.literal(11)
    assert Value.field(matching, 10) == Value.step(Value.input(), :site)

    updated = Value.map_call(:put, [rows, Value.literal(:id), Value.literal(:same)])
    assert updated == Value.put(base, :id, Value.literal(:same))
  end

  test "a wide tuple join keeps a late input out of the rejected rows" do
    tuples =
      for i <- 1..12 do
        payload = if i == 11, do: Value.input(), else: Value.literal(:fixed)
        Value.aggregate({:tuple, 2}, [{0, Value.literal(i)}, {1, payload}])
      end

    rows = Value.union(tuples)
    assert Choices.expand(rows) == Enum.concat(tuples)
    {matched, rest} = Value.split(Value.step(rows, :site), ast("{11, _}"))
    assert Value.field(matched, 1) == Value.step(Value.input(), :site)
    assert Value.field(rest, 1) == Value.literal(:fixed)
  end

  test "LiveView keeps the assign on a socket in a later row" do
    fun = %{file: "example.ex", module: [:Example], kind: :live_view, name: :handle_event}

    sockets =
      for i <- 1..12 do
        Value.aggregate(:socket, assigns: Value.aggregate(:open_map, id: Value.literal(i)))
      end
      |> Value.union()

    call = ast("assign(socket, :item, input)")
    updated = LiveView.assign([sockets, Value.literal(:item), Value.input()], call, fun)
    reply = Value.aggregate({:tuple, 2}, [{0, Value.literal(:noreply)}, {1, updated}])
    assigns = LiveView.returned(fun, reply, %{})[{fun.file, fun.module}]
    {selected, _} = Value.split(assigns, ast("%{id: 12}"))
    assert [[{_, _, _, marker}]] = selected |> Value.field(:item) |> Value.trails()
    assert marker =~ "@item"
  end

  test "nested alternatives pay for depth and width without charging siblings twice" do
    choice = Value.union([Value.literal(:left), Value.input()])

    deep =
      Enum.reduce(1..14, choice, fn _, values ->
        Value.union([Value.aggregate(:map, item: values), Value.literal(:none)])
      end)

    selected = Enum.reduce(1..14, deep, fn _, values -> Value.field(values, :item) end)
    assert selected == Value.unknown()

    many = Value.aggregate(:map, for(i <- 1..70, do: {i, Value.input()}))

    alternatives = Value.union([many, Value.put(many, 2, Value.literal(0))])
    packed = Value.aggregate(:map, item: alternatives)
    assert Value.field(packed, :item) == alternatives
    assert Value.put(packed, :second, alternatives) == Value.unknown()
  end

  test "overflow cannot turn a late input or unknown into proof of a constant" do
    literals = Enum.map(1..10, &Value.literal/1)
    assert Value.trails(Value.union(literals ++ [Value.input()])) == [[]]
    assert hd(Value.unknown()) in Value.union(literals ++ [Value.unknown()])
    assert Value.union(literals) |> length() == 8
  end

  test "unknown fields preserve explicit overwrites and literal Map.get defaults" do
    key = Value.literal(:name)
    unknown_map = Value.input()
    default = Value.literal("fixed")

    assert Value.map_call(:get, [unknown_map, key, default]) ==
             Value.union([unknown_map, default])

    updated = Value.map_call(:put, [unknown_map, key, Value.unknown()])
    assert Value.map_call(:get, [updated, key]) == Value.unknown()
    assert Value.field(updated, :other) == unknown_map
    assert Value.map_call(:get, [Value.tag(:map), key, default]) == default
    assert Value.map_call(:get, [unknown_map, Value.unknown()]) == Value.unknown()

    assert [ok, error] = Value.map_call(:fetch, [unknown_map, key])
    assert Value.field([ok], 1) == unknown_map
    assert [error] == Value.literal(:error)
    assert Value.map_call(:fetch, [Value.tag(:map), key]) == [error]

    for {op, args} <- [get: [key, unknown_map], put: [key, unknown_map], fetch: [key]] do
      assert Value.map_call(op, [Value.literal(nil) | args]) == []
    end
  end

  test "matching known shapes distinguishes incompatible tags, absent keys and unknown fields" do
    [tuple] = Value.aggregate({:tuple, 2}, [{0, Value.literal(:ok)}, {1, Value.unknown()}])
    [map] = Value.aggregate(:map, name: Value.input())
    [literal] = Value.literal(false)
    assert Value.known?(tuple, ast("{:ok, 1}")) == :maybe
    assert Value.known?(tuple, ast("{:ok, x}")) == :yes
    assert Value.known?(tuple, ast("%{}")) == :no
    assert Value.known?(map, ast("{:ok, x}")) == :no
    assert Value.known?(map, false) == :no
    assert Value.known?(map, ast("%{missing: x}")) == :no
    assert Value.known?(map, ast("%{^key => x}")) == :maybe
    assert Value.known?(literal, ast("%{name: name}")) == :no
    assert Value.known?(literal, ast("^pinned")) == :maybe
    refute Value.literal_entry?(ast("unquote_splicing(fields)"))
    assert Pattern.supported?(ast("whole = {:ok, :tag, %{name: name}}"))
    refute Pattern.supported?(ast("[item]"))
    assert Value.known?(tuple, ast("whole = {:ok, value}")) == :yes
    assert Value.known?(tuple, ast("whole = {:error, value}")) == :no
    assert Value.known?(tuple, ast("{:error, value} = whole")) == :no
    assert Value.known?(tuple, ast("{:ok, false} = whole")) == :maybe
  end

  test "bounded shapes and evidence stop carrying paths after the analysis limits" do
    large = Enum.reduce(1..128, Value.tag(:map), &Value.put(&2, &1, Value.input()))
    assert large == Value.unknown()
    deep = Enum.reduce(1..15, Value.input(), fn _, v -> Value.aggregate(:map, key: v) end)
    assert Enum.reduce(1..15, deep, fn _, v -> Value.field(v, :key) end) == Value.unknown()
    assert Enum.reduce(1..49, Value.input(), &Value.step(&2, &1)) == Value.unknown()
    choices = Value.union(for v <- 1..20, do: Value.literal(v))
    assert length(choices) == 8
  end

  test "pinned and sibling patterns preserve outer bindings across reassignments" do
    env = %{old: {[], Value.input()}, other: {[], Value.literal(1)}}
    pair = Value.aggregate({:tuple, 2}, [{0, Value.input()}, {1, Value.literal(0)}])
    matched = Pattern.bind(ast("whole = {name, ^other}"), pair, env)
    assert Pattern.read(matched, :whole) == pair
    assert Pattern.read(matched, :name) == Value.input()
    assert Pattern.read(matched, :other) == Value.literal(1)
    cleared = Pattern.bind(ast("[old, ^other]"), Value.unknown(), matched)
    assert Pattern.read(cleared, :old) == Value.unknown()
    assert Pattern.read(cleared, :other) == Value.literal(1)
    assert Pattern.merge_writes(matched, cleared, matched) == cleared
    assert Pattern.merge_writes(env, matched, env) == matched
    assert Pattern.bind(ast("%{unquote_splicing(fields)}"), Value.input(), env) == env
  end

  test "only reachable boolean arms and valid strict operands can contribute evidence" do
    for source <- [
          "if %{}, do: input, else: nil",
          "unless false, do: input",
          "unless {:ok, 0}, do: nil, else: input",
          "if input, do: input",
          "true and input",
          "false or input",
          "input || false",
          "input && input"
        ] do
      assert Value.trails(result(source)) != [], source
    end

    for source <- [
          "false && input",
          "true || input",
          "unless true, do: input",
          "input and nil",
          "input or nil",
          "input && false"
        ] do
      assert Value.trails(result(source)) == [], source
    end

    assert result("1 and input") == []
    assert result("%{} or input") == []
    assert elem(evaluate("false && File.read(input)"), 1) == %{}

    source = "true && File.read(input)"
    {:&&, _, [true, read]} = ast(source)
    assert {_, %{"flow.ex" => %{0 => %{^read => [[_ | _]]}}}} = evaluate(source)
  end

  test "with and case isolate bindings and stop evaluating an impossible match" do
    assert result("with {:ok, x} <- :error, do: x") == Value.literal(:error)
    assert result("with x = 1, {:ok, _} = :error, do: x") == []
    assert result("with x = 1, do: x") == Value.literal(1)
    assert result("case 1 do x when false -> input; _ -> nil end") == Value.literal(nil)
    assert result("case 1 do x when true -> x; _ -> input end") == Value.literal(1)
    assert result("case 1 do :error when flag -> input; _ -> 0 end") == Value.literal(0)
    maybe = result("case 1 do x when flag -> x; _ -> 0 end")
    assert maybe == Value.union([Value.literal(1), Value.literal(0)])
    assert result("with([:unsupported])") == Value.unknown()
    assert result("with(x)") == Value.unknown()
    assert result("case 1 do :unsupported end") == Value.unknown()
    assert evaluate("a = input\n{:ok, _} = :error\nFile.read(a)") == {[], %{}}
    assert evaluate("File.read({:ok, _} = :error)") == {[], %{}}
  end

  test "sibling arguments read their original bindings and export their writes" do
    assert result("x = input\n{(x = 1), x}") |> Value.field(1) |> Value.trails() != []
    assert result("x = input\nopaque(x = 1, x)\nx") == Value.literal(1)
    assert result("x = input\n%{(x = 1) => x}\nx") == Value.literal(1)
    assert result("%{unquote_splicing(fields)}") == Value.unknown()
    assert result("handler.(input)") == Value.unknown()
    assert result("Unknown.read()") == Value.unknown()
    assert result("receive do x -> input end") == Value.unknown()
  end

  test "helper registry includes opaque heads and skips dynamically generated names" do
    source = """
    defmodule Elixir.Example do
      defdelegate get(value), to: Elsewhere
      def unquote(name)(x), do: x
      def guarded(x) when is_binary(x), do: x
      def nested(x), do: x.body["value"]
      def remote, do: Other.value()
    end
    """

    defs = Flow.definitions(ast(source), "example.ex", %{})
    assert Enum.map(defs, & &1.name) == [:get, :guarded, :nested, :remote]
    assert hd(defs).body == :opaque
    assert Enum.at(defs, 1).guarded?
    assert Enum.at(defs, 2).return == {:param, :x, [:body, "value"]}
    assert Enum.at(defs, 3).return == :interpret
  end

  test "LiveView ownership requires a known unshadowed assign and a supported return" do
    call = ast("assign(s, :key, v)")

    for {imports, allowed} <- [
          {%{[:Other] => {:only, [assign: 3]}}, false},
          {%{[:Phoenix, :Component] => {:except, [assign: 3]}}, false},
          {%{[:Phoenix, :Component] => {:only, [assign: 3]}}, true},
          {%{[:Other] => {:only, [assign: 2]}}, true}
        ] do
      Lexical.with_context(%{call => %{imports: imports}}, fn ->
        assert Lexical.live_assign?(call) == allowed
      end)
    end

    refute Lexical.live_assign?(call)
    assert Lexical.resolved_module(call) == nil
    assert LiveView.assign([Value.unknown()], call, %{file: "sample.ex"}) == Value.unknown()
    assert LiveView.raw_flows([:unsupported], Value.tag(:map), "sample.ex") == %{}
  end
end
