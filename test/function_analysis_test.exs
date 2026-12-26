defmodule Sobelow.FunctionAnalysisTest do
  use ExUnit.Case, async: false
  alias Sobelow.{FunctionAnalysis, Lexical, Parse}

  @sources [
    "def read(path), do: File.read(path)",
    "def read(path), do: path |> String.trim() |> File.read()",
    "def read(path), do: Enum.map(path, &File.read/1)",
    "def read(path), do: Enum.map(path, &File.read/unquote(length(path)))",
    "def read(path), do: path |> then(fn item -> File.read(item) end)",
    "def read(path) do\nif path, do: File.read(path), else: File.read!(path)\nend",
    ~S|def read(path \\ File.read("default")), do: File.read(path)|,
    "def read(path), do: :erlang.binary_to_atom(path)",
    "def read(path), do: Enum.map(path, &:erlang.binary_to_atom/1)",
    "def read(path), do: path |> :erlang.binary_to_atom(:utf8)",
    "def read(path), do: path |> read |> File.read()",
    "def read(path), do: path |> custom(do: read(path))",
    "def read(path), do: path |> :invalid",
    "def read(path), do: read(read(path))"
  ]

  test "shared analysis preserves helper results including captures, pipes and declarations" do
    for source <- @sources do
      ast = Code.string_to_quoted!(source, columns: true)
      expected = results(ast)
      assert FunctionAnalysis.with_fun(ast, fn -> results(ast) end) == expected
    end
  end

  test "analysis retains lexical alias and imported arity decisions" do
    ast =
      Code.string_to_quoted!(
        """
        defmodule Example do
          alias File, as: FS
          import Ecto.Adapters.SQL, only: [query: 3]
          def read(path), do: path |> FS.read()
          def sql(repo, value), do: query(repo, value, [])
          def wrong_arity(repo, value), do: query(repo, value)
        end
        """,
        columns: true
      )

    functions =
      Map.new(Lexical.functions(ast), fn {{:def, _, [{name, _, _} | _]} = fun, context} ->
        {name, {fun, context}}
      end)

    for {name, type, module, inputs} <- [
          {:read, :read, [:File], [[:path]]},
          {:sql, :query, :SQL, [[:repo]]},
          {:wrong_arity, :query, :SQL, []}
        ] do
      {fun, context} = Map.fetch!(functions, name)

      Lexical.with_context(context, fn ->
        {calls, _, {^name, _}} = Parse.get_fun_vars_and_meta(fun, 0, type, module)
        assert Enum.map(calls, &elem(&1, 1)) == inputs
        expected = results(fun)
        assert FunctionAnalysis.with_fun(fun, fn -> results(fun) end) == expected
      end)
    end
  end

  test "nested contexts and exceptions restore analysis" do
    first = Code.string_to_quoted!("def first(path), do: File.read(path)")
    second = Code.string_to_quoted!("def second(path), do: File.read!(path)")

    marker = fn -> FunctionAnalysis.fetch(first, :marker, &make_ref/0) end

    outer =
      FunctionAnalysis.with_fun(first, fn ->
        before = results(first)
        saved = marker.()

        assert_raise RuntimeError, "stop", fn ->
          FunctionAnalysis.with_fun(second, fn ->
            refute marker.() == saved
            raise "stop"
          end)
        end

        assert marker.() == saved
        assert results(first) == before
        saved
      end)

    refute marker.() == outer
    assert results(second) == FunctionAnalysis.with_fun(second, fn -> results(second) end)
  end

  test "confidence follows the same prefixes across reassignment, branches and captures" do
    fun =
      Code.string_to_quoted!(
        """
        def read(path) do
          local = path
          File.read(local)
          local = unrelated()
          File.read(local)
          if path, do: File.read(path)
          Enum.map(path, &File.read/1)
          after_sink = path
        end
        """,
        columns: true
      )

    collect = fn ->
      Sobelow.Finding.init("Traversal.FileModule: test", "file.ex")
      |> Sobelow.Finding.multi_from_def(fun, Parse.get_fun_vars_and_meta(fun, 0, :read, [:File]))
    end

    expected = collect.()
    grades = Enum.map(expected, &{&1.vuln_line_no, &1.confidence})
    assert Enum.sort(grades) == [{3, :high}, {5, :medium}, {6, :high}, {7, :medium}]
    assert FunctionAnalysis.with_fun(fun, collect) == expected
  end

  test "a bare pipe sink sees aliases before a later reassignment" do
    fun =
      Code.string_to_quoted!("""
      def show(param) do
        local = param
        local |> render
        local = unrelated()
      end
      """)

    collect = fn ->
      Sobelow.Finding.init("Test: confidence", "file.ex")
      |> Sobelow.Finding.multi_from_def(fun, Parse.get_fun_vars_and_meta(fun, 0, :render, nil))
    end

    assert [%{confidence: :high, vuln_variable: :local}] = collect.()
    assert FunctionAnalysis.with_fun(fun, collect) == collect.()
  end

  test "existing source fixtures retain sink selection and full finding structs" do
    targets = [
      {:read, 0, [:File]},
      {:cp, 1, [:File]},
      {:query, 1, :SQL},
      {:query, 0, :Repo},
      {:send_resp, 2, :Conn},
      {:send_file, 2, :Conn},
      {:send_download, 1, :Controller},
      {:eval_string, 0, [:Code]},
      {:to_atom, 0, [:String]},
      {:raw, 0, :HTML}
    ]

    fixtures =
      Path.wildcard("test/fixtures/**/*.ex")
      |> Enum.flat_map(fn path ->
        ast = path |> File.read!() |> Code.string_to_quoted!(columns: true)
        Map.to_list(Lexical.functions(ast))
      end)

    assert fixtures != []

    extra = """
    def copy(path), do: File.cp("in", path)
    def select(query), do: Repo.query(query)
    """

    dynamic = extra |> Code.string_to_quoted!(columns: true) |> Lexical.functions()
    functions = fixtures ++ Map.to_list(dynamic)

    for {type, index, module} = target <- targets do
      matches =
        for {fun, context} <- functions do
          Lexical.with_context(context, fn ->
            collect = fn ->
              parsed = Parse.get_fun_vars_and_meta(fun, index, type, module)
              finding = Sobelow.Finding.init("Compatibility: sink", "fixture.ex")
              {parsed, Sobelow.Finding.multi_from_def(finding, fun, parsed)}
            end

            {parsed, findings} = collect.()
            assert FunctionAnalysis.with_fun(fun, collect) == {parsed, findings}
            findings != []
          end)
        end

      assert Enum.any?(matches), "No findings for #{inspect(target)}"
    end
  end

  defp results(ast) do
    for type <- [:read, :read!, :query, :|>, :binary_to_atom], module <- [nil, [:File], :SQL] do
      {Parse.get_fun_vars_and_meta(ast, 0, type, module), Parse.get_funs_of_type(ast, type),
       Parse.get_aliased_funs_of_type(ast, type, [:File]),
       Parse.get_erlang_funs_of_type(ast, type), Parse.get_pipe_funs(ast),
       Parse.get_erlang_fun_vars_and_meta(ast, 0, type, :erlang)}
    end
  end
end
