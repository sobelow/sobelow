defmodule Sobelow.MetadataTest do
  use ExUnit.Case, async: false
  alias Sobelow.Parse
  alias Sobelow.Parse.Metadata

  setup do
    previous = Application.fetch_env(:sobelow, :skip)

    on_exit(fn ->
      case previous do
        :error -> Application.delete_env(:sobelow, :skip)
        {:ok, value} -> Application.put_env(:sobelow, :skip, value)
      end

      assert Application.fetch_env(:sobelow, :skip) == previous
    end)
  end

  test "only specs for the following name and arity carry earlier skips to the definition" do
    Application.put_env(:sobelow, :skip, true)

    for {spec, head, applies?} <- [
          {"read() :: term()", "read", true},
          {"read(binary()) :: term()", ~S/read(path, opts \\ [])/, true},
          {"read() :: term()", "read(path)", false},
          {"other(binary()) :: term()", "read(path)", false},
          {"unquote(generated_spec)", "read(path)", false}
        ] do
      ast =
        Code.string_to_quoted!("""
        @sobelow_skip ["Traversal.FileModule"]
        @spec #{spec}
        @deprecated "Use the new API"
        @sobelow_skip ["Misc.BinToTerm"]
        def #{head}, do: :ok
        """)

      {:__block__, _, statements} = ast
      key = Metadata.definition_key(List.last(statements))

      checks =
        if applies?, do: ["Traversal.FileModule", "Misc.BinToTerm"], else: ["Misc.BinToTerm"]

      assert Metadata.function_skips(ast) == %{key => checks}, spec
    end
  end

  test "quoted declarations cannot set roles or imports for their enclosing module" do
    for extra <- ["", "defimpl Show, for: Integer, do: def(format(x), do: x)"] do
      ast =
        Code.string_to_quoted!("""
        defmodule Builder do
          use Real
          def controller do
            quote do
              use Web, :controller
              quote do
                use Phoenix.Endpoint
                import Ecto.Adapters.SQL
              end
              use Phoenix.Router
            end
          end
          import Local
          def echo(quote), do: quote
        end
        #{extra}
        """)

      {file, [builder | _] = modules} = Parse.file_metadata(ast)
      assert file == Parse.get_meta_funs(ast)
      assert modules == Parse.get_module_meta_funs(ast)

      for meta <- [file, builder] do
        assert [{:use, _, [{:__aliases__, _, [:Real]}]}] = meta.use_funs
        assert [{:import, _, [{:__aliases__, _, [:Local]}]}] = meta.import_funs
      end

      assert [_, {:def, _, [_, [do: {:quote, _, _}]]}] = builder.def_funs
    end
  end

  test "each protocol and implementation has its own definitions and imports" do
    ast =
      Code.string_to_quoted!("""
      defmodule Ordinary do
        use Web, :controller
        def show(x), do: x
        defimpl Show do
          import Other
          def format(x), do: x
        end
      end
      defprotocol Show do
        def format(x)
      end
      defimpl Show, for: BitString do
        def format(x), do: clean(x)
        defp clean(x), do: x
      end
      defimpl Show, for: Integer, do: def(format(x), do: x)
      """)

    {_, contexts} = Parse.file_metadata(ast)
    assert contexts == Parse.get_module_meta_funs(ast)

    assert Enum.map(contexts, fn context ->
             for {_, _, [{name, _, _} | _]} <- context.def_funs, do: name
           end) == [[:show], [:format], [:format], [:clean, :format], [:format]]

    assert Enum.map(contexts, &length(&1.use_funs)) == [1, 0, 0, 0, 0]
    assert Enum.map(contexts, &length(&1.import_funs)) == [0, 1, 0, 0, 0]
  end

  test "combined metadata matches separate extraction for nested modules and skips" do
    sources = [
      "File.read(path)",
      "",
      """
      defmodule Parent do
        use Web, :controller
        @value 1
        @sobelow_skip ["Traversal.FileModule"]
        def read(path), do: File.read(path)
        defmodule Child do
          use Ecto.Repo
          import Ecto.Adapters.SQL
          @sobelow_skip ["Config.CSRF"]
          pipeline :browser do
            plug :accepts, ["html"]
          end
          def query(value), do: query(__MODULE__, value, [])
        end
      end
      defmodule Sibling do
        def read(path), do: File.read(path)
      end
      """,
      """
      defmodule FunctionBuilder do
        def build(path) do
          defmodule FunctionChild do
            def read(path), do: File.read(path)
          end
          File.read(path)
        end
      end
      """,
      """
      defmodule AttributeBuilder do
        @nested (defmodule AttributeChild do
          def read(path), do: File.read(path)
        end)
      end
      """,
      """
      defmodule Builder do
        @nested defmodule AttributeChild do
          def read(path), do: File.read(path)
        end
        def build(path) do
          defmodule FunctionChild do
            def read(path), do: File.read(path)
          end
          File.read(path)
        end
      end
      """,
      """
      defmodule module_name(use(Web, :controller)) do
        def read(path), do: File.read(path)
      end
      """
    ]

    for skip <- [true, false], source <- sources do
      Application.put_env(:sobelow, :skip, skip)
      ast = Code.string_to_quoted!(source)

      assert Parse.file_metadata(ast) ==
               {Parse.get_meta_funs(ast), Parse.get_module_meta_funs(ast)}
    end
  end

  test "nested skip blocks retain traversal order when declaration locations repeat" do
    blocks =
      for check <- ["first", "second"] do
        Code.string_to_quoted!("""
        @sobelow_skip ["#{check}"]
        @doc false
        defp helper, do: :ok
        @sobelow_skip ["#{check}"]
        pipeline :browser do
          plug :fetch_session
        end
        """)
      end

    ast = {:__block__, [], blocks}
    Application.put_env(:sobelow, :skip, true)
    assert Map.values(Metadata.function_skips(ast)) == [["second"]]
    assert [{pipeline, ["second"]}, {pipeline, ["second"]}] = Parse.get_pipelines_with_skips(ast)

    Application.put_env(:sobelow, :skip, false)
    assert Metadata.function_skips(ast) == %{}
    assert [{^pipeline, []}, {^pipeline, []}] = Parse.get_pipelines_with_skips(ast)
  end
end
