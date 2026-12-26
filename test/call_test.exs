defmodule Sobelow.CallTest do
  use ExUnit.Case, async: true

  alias Sobelow.{FunctionAnalysis, Lexical}
  alias Sobelow.Parse.Calls
  alias Sobelow.Program.Call

  test "effective arguments distinguish pipes, captures, zero arity and direct calls" do
    ast =
      Code.string_to_quoted!(
        """
        defmodule Elixir.Recorded do
          alias File, as: Storage
          def visit(path) do
            path |> Storage.read()
            Storage.read(path)
            &Storage.read/1
            &Storage.cwd/0
          end
        end
        """,
        columns: true
      )

    [{fun, context}] = Map.to_list(Lexical.functions(ast))
    assert Lexical.file_calls(ast) == context
    assert map_size(Lexical.function_scopes(ast, project_modules: true)) == 1

    Lexical.with_context(context, fn ->
      FunctionAnalysis.with_fun(fun, fn ->
        calls =
          Calls.calls_with_args(fun, [{{:required, [:File]}, :read, [1]}, {[:File], :cwd, [0]}])

        assert length(calls) == 4

        summaries =
          for {original, name, args} <- calls do
            info = Calls.describe(fun, original)
            assert info.name == name
            assert info.module == [:File]
            assert info.arity == length(args)
            {info.kind, name, info.arity}
          end

        assert Enum.sort(summaries) ==
                 Enum.sort([
                   {:pipe, :read, 1},
                   {:direct, :read, 1},
                   {:capture, :read, 1},
                   {:capture, :cwd, 0}
                 ])

        assert Calls.describe(fun, nil) == nil
      end)
    end)
  end

  test "import selection uses effective arities for pipes and zero-arity captures" do
    ast =
      Code.string_to_quoted!("""
      defmodule Imported do
        import File, only: [read: 1, cwd: 0]
        def visit(path) do
          read(path, [])
          path |> read()
          &cwd/0
        end
      end
      """)

    [{fun, context}] = Map.to_list(Lexical.functions(ast))
    specs = [{{:required, [:File]}, :read, [1, 2]}, {[:File], :cwd, [0]}]
    calls = fn -> Calls.calls_with_args(fun, specs) end
    assert calls.() == []

    Lexical.with_context(context, fn ->
      assert [{{:read, _, []}, :read, [{:path, _, nil}]}, {{:&, _, _}, :cwd, []}] = calls.()
      assert FunctionAnalysis.with_fun(fun, calls) == calls.()
    end)
  end

  test "unresolved callable expressions do not assume an owner or a name" do
    ast = Code.string_to_quoted!("callback.(value)")
    assert Call.describe(ast, %{}, %{}) == %{kind: :direct, arity: 1, name: nil, module: nil}
  end

  test "content type metadata does not confuse an unrelated header with a media type" do
    alias Sobelow.XSS.SendResp

    for call <- ["put_resp_header", "Plug.Conn.put_resp_header"] do
      header = Code.string_to_quoted!(~s[#{call}(conn, "content-type", "text/plain")])
      assert SendResp.get_content_type(header) == "text/plain"
    end

    assert SendResp.get_content_type(
             Code.string_to_quoted!(~s[put_resp_header(conn, "name", "x")])
           ) == :unknown

    assert SendResp.get_content_type(:absent) == :unknown
  end
end
