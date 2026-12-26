defmodule SobelowTest.E2E.TermFlowTest do
  use Sobelow.ScanCase, async: false

  defp lines(source) do
    path = temp_fixture_file("basic", "lib/term_flow.ex", source)

    scan("basic", only: ["Misc.BinToTerm"])
    |> findings_for("Misc.BinToTerm")
    |> Enum.filter(&(&1["file"] == path))
    |> Enum.map(& &1["line"])
    |> Enum.sort()
  end

  test "unrelated handlers and ignored sources cannot activate ETF diagnostics" do
    temp_fixture_file("basic", "lib/recursive.ex", """
    defmodule Recursive do
      def read(conn), do: step(conn.params["item"])
      defp step(item), do: step(item)
      def other(conn), do: Other.non_executable_binary_to_term(conn.params["item"], [:safe])
    end
    """)

    path =
      temp_fixture_file("basic", "lib/ignored.ex", """
      defmodule Ignored do
        def read(conn), do: step(conn.params["item"])
        defp step(item) when is_binary(item), do: Plug.Crypto.non_executable_binary_to_term(item, [:safe])
        defp step(item), do: step(item)
      end
      """)

    {out, err} = scan_io("basic")
    assert err =~ ~r/ignored\.ex:2:\d+[^\n]*recursive call/
    assert [%{"file" => ^path, "line" => 3}] = findings_for(Jason.decode!(out), "Misc.BinToTerm")

    for options <- [
          [only: ["Misc.BinToTerm"], ignored_files: [Path.expand(path)]],
          [only: ["DOS.BinToAtom"]],
          [ignored: ["Misc.BinToTerm"]]
        ] do
      {out, err} = scan_io("basic", options)
      assert [] = findings_for(Jason.decode!(out), "Misc.BinToTerm")
      refute err =~ "ETF handoff"
      refute err =~ "recursive call"
    end
  end

  test "imports and nontrailing declaration defaults use the argument that reaches the decoder" do
    assert lines(~S"""
           defmodule Formatter do
             def parse(prefix \\ :plain, raw, mode \\ :json)
             def parse(_prefix, raw, _mode), do: Plug.Crypto.non_executable_binary_to_term(raw, [:safe])
             def other(_prefix \\ :plain, raw), do: Plug.Crypto.non_executable_binary_to_term(raw, [:safe])
           end
           defmodule Web.Action do
             use Web, :controller
             import Formatter, only: [parse: 2, other: 2]
             def index(_conn, params) do
               Consumer.take(parse(:prefix, params["item"]))
               Consumer.take(other(params["item"], :constant))
             end
           end
           """) == [3]
  end

  test "guard facts apply to the tested path and expire on rebinding" do
    assert lines("""
           defmodule Fields do
             def checked(conn) do
               data = Plug.Crypto.non_executable_binary_to_term(conn.params.cursor, [:safe])
               if is_integer(data.id) and is_binary(data.label), do: Consumer.take(data.id)
             end
             def rebound(conn) do
               data = Plug.Crypto.non_executable_binary_to_term(conn.params.cursor, [:safe])
               if is_integer(data.id) do
                 data = Plug.Crypto.non_executable_binary_to_term(conn.body_params.cursor, [:safe])
                 Consumer.take(data.id)
               end
             end
             def sibling(conn) do
               data = Plug.Crypto.non_executable_binary_to_term(conn.params.cursor, [:safe])
               if is_integer(data.id), do: Consumer.take(data.other)
             end
           end
           """) == [9, 14]
  end

  test "field selection sees nested updates, missing keys and both arms of a branch" do
    assert lines("""
           defmodule Updated do
             def read(conn) do
               item = Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])
               map = %{item: item, status: :old}
               changed = %{map | status: :new}
               Consumer.take(changed.item)
             end
             def changed(conn) do
               item = Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])
               map = %{item: item, status: :old}
               changed = %{map | item: 42}
               Consumer.take(changed.item)
               Consumer.take(map[:missing])
             end
             def choice(conn, flag) do
               raw = if flag, do: %{q: conn.params["q"]}, else: %{q: :fixed}
               Consumer.take(Plug.Crypto.non_executable_binary_to_term(raw.q, [:safe]))
             end
           end
           """) == [3, 17]
  end

  test "tuple and list patterns do not validate their selected elements" do
    assert lines("""
           defmodule Elements do
             def tuple(conn) do
               {:ok, value} = Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])
               Consumer.take(value)
             end
             def list(conn) do
               [value] = Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])
               if is_binary(value), do: Consumer.take(value)
             end
             def nested(conn) do
               {_, [value], _} = Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])
               Consumer.take(value)
             end
             def packed(conn) do
               [value] = [Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])]
               Consumer.take(value)
             end
           end
           """) == [3, 11, 15]
  end

  test "deferred expressions do not establish a handoff while a callback invocation does" do
    assert lines("""
           defmodule Deferred do
             def pending(conn) do
               fn -> Consumer.take(Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])) end
               &Consumer.take(&1, Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe]))
               quote(do: Consumer.take(Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])))
             end
             def invoke(conn, callback) do
               value = Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])
               callback.(value)
             end
           end
           """) == [8]
  end

  test "one-line implementations can resolve local helpers without lending them to siblings" do
    source = """
    defimpl Fetch, for: Map, do: (
      defp read(raw), do: Plug.Crypto.non_executable_binary_to_term(raw, [:safe])
      def call(conn), do: read(conn.params["q"])
    )
    defimpl Fetch, for: List, do: (
      def call(conn), do: read(conn.params["q"])
    )
    """

    assert lines(source) == [2]
    only_list = String.replace(source, "def call(conn)", "defp call(conn)", global: false)
    assert lines(only_list) == []
  end

  test "incomplete macro forms never prevent later usable functions from being scanned" do
    assert lines("""
           defmodule Incomplete do
             def empty(conn) do
               with(conn)
               if(conn)
               case(conn, do: :missing)
               case(conn, do: [:missing])
               with x = y <- conn, do: x
             end
             def good(conn, flag) do
               Consumer.take(if(flag, do: Plug.Crypto.non_executable_binary_to_term(conn.params["q"], [:safe])))
             end
           end
           """) == [10]
  end

  test "equal choices cannot grow exponentially or hide a later request field" do
    steps = String.duplicate("    payload = if flag, do: payload, else: payload\n", 42)

    assert lines("""
           defmodule Repeat do
             def read(conn, flag) do
               payload = :fixed
           #{steps}    choice = if flag, do: payload, else: conn.params["cursor"]
               Plug.Crypto.non_executable_binary_to_term(choice, [:safe])
             end
           end
           """) == [47]
  end

  test "nested receiver choices share a limit even when each individual choice fits" do
    arms = for i <- 1..7, do: "#{i} -> if flag, do: Choice#{i}, else: Option#{i}"

    temp_fixture_file("basic", "lib/choose.ex", """
    defmodule Choice1 do
      def read(raw), do: Plug.Crypto.non_executable_binary_to_term(raw, [:safe])
    end
    defmodule Choose do
      def run(conn, flag, id) do
        receiver = case id do
          #{Enum.join(arms, "\n")}
        end
        receiver.read(conn.params["field"])
      end
    end
    """)

    {_out, err} = scan_io("basic", only: ["Misc.BinToTerm"])
    assert err =~ "alternative limit"
    assert err =~ "choose.ex"
  end

  test "alias and argument shape alone cannot establish a request source" do
    assert lines("""
           defmodule Inputs do
             def resolver(_parent, args, %{metadata: _}) do
               Plug.Crypto.non_executable_binary_to_term(args.field, [:safe])
             end
             def local(%{} = conn) do
               Plug.Crypto.non_executable_binary_to_term(conn.params.field, [:safe])
             end
             def typed(%Plug.Conn{} = conn) do
               [raw] = conn.params.fields
               Plug.Crypto.non_executable_binary_to_term(raw, [:safe])
             end
           end
           """) == [10]
  end

  test "scalar-looking shadowed or unrelated calls cannot validate the result" do
    assert lines("""
           defmodule Predicate do
             import Kernel, except: [is_integer: 1]
             defp is_integer(_), do: true
             def test(conn) do
               data = Plug.Crypto.non_executable_binary_to_term(conn.params.q, [:safe])
               if is_integer(data), do: data
             end
           end
           defmodule OtherPredicates do
             def test(conn) do
               data = Plug.Crypto.non_executable_binary_to_term(conn.params.q, [:safe])
               if is_integer(Other.build().id) and is_integer(other()[:id]), do: data
             end
           end
           """) == [5, 11]
  end

  test "encoded fields in aggregates retain provenance across unrelated scalar guards" do
    assert lines("""
           defmodule Aggregate do
             def run(conn) do
               fields = %{raw: conn.params["cursor"], id: 0}
               updated = %{fields | id: 1}
               wrapped = if conn.params["present"], do: {updated.raw, 1}, else: :missing
               if is_integer(updated.id) and is_atom(wrapped) do
                 Plug.Crypto.non_executable_binary_to_term(updated.raw, [:safe])
               end
             end
           end
           """) == [7]
  end
end
