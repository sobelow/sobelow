defmodule Sobelow.Utils do
  @moduledoc false

  alias Sobelow.Parse
  alias Sobelow.Scan.{Inputs, SourceTree}

  @doc "Recognize controller declarations from the module's use expressions."
  @spec controller?([Macro.t()]) :: boolean()
  def controller?(uses) do
    has_use_type?(uses, :controller) or phoenix?(uses, :Controller)
  end

  @doc "Recognize Phoenix routers from their direct or application-specific use declarations."
  @spec router?([Macro.t()]) :: boolean()
  def router?(uses) do
    has_use_type?(uses, :router) or phoenix?(uses, :Router)
  end

  @doc "Check for a Phoenix endpoint declaration."
  @spec endpoint?([Macro.t()]) :: boolean()
  def endpoint?(uses), do: phoenix?(uses, :Endpoint)

  defp phoenix?(uses, module) do
    Enum.any?(uses, fn
      {:use, _, [{:__aliases__, _, [:Phoenix, ^module]} | _]} -> true
      _ -> false
    end)
  end

  @doc "Match the second argument of a use declaration against an application role."
  @spec has_use_type?([Macro.t()], atom()) :: boolean()
  def has_use_type?([{:use, _, [_, type]} | _], type), do: true
  def has_use_type?([_ | t], type), do: has_use_type?(t, type)
  def has_use_type?(_, _), do: false

  @doc """
  Whether `uses` contains a `use` of `module`, given as alias segments.

      uses?(use_funs, [:Ecto, :Repo])
  """
  @spec uses?([Macro.t()], [atom()]) :: boolean()
  def uses?(uses, module), do: references?(uses, :use, module)

  @doc """
  Whether `imports` contains an `import` of `module`, given as alias segments.
  """
  @spec imports?([Macro.t()], [atom()]) :: boolean()
  def imports?(imports, module), do: references?(imports, :import, module)

  defp references?(nodes, kind, module) do
    Enum.any?(nodes, fn
      {^kind, _, [{:__aliases__, _, aliases} | _]} -> alias_of?(aliases, module)
      _ -> false
    end)
  end

  # The module may have been aliased first, so only the tail of its name appears:
  # `alias Ecto.Adapters.SQL; import SQL` gives `[:SQL]`. Matching on a suffix
  # accepts that without accepting an unrelated `Some.Other.SQL`.
  defp alias_of?([], _module), do: false
  defp alias_of?(aliases, module), do: Enum.take(module, -length(aliases)) == aliases

  # Windows expands relative and rooted paths onto the current drive. Remove that
  # drive so filenames and skip hashes match Unix. An absolute path keeps its own.
  @doc "Expand a path and remove its leading slash for historical finding filenames."
  @spec normalize_path(Path.t()) :: Path.t()
  def normalize_path(""), do: normalize_path(Path.expand("."))

  def normalize_path(filename) do
    path = Path.expand(filename, "/")
    root = if Path.type(filename) == :absolute, do: "/", else: path |> Path.split() |> hd()
    String.replace_prefix(path, root, "")
  end

  @doc "List selected Elixir sources under a root, excluding templates."
  @spec all_files(Path.t(), Path.t()) :: [Path.t()]
  def all_files(filepath, _directory \\ "") do
    filepath |> SourceTree.list(templates: false) |> elem(0)
  end

  @doc "List supported templates, treating a missing optional directory as empty."
  @spec template_files(Path.t(), Path.t()) :: [Path.t()]
  def template_files(filepath, _directory \\ "") do
    filepath |> SourceTree.list(optional: true) |> elem(1)
  end

  # Setup Utils
  @doc """
  Read the project app name from quoted Mix configuration. Unresolved expressions can remain
  as syntax.
  """
  @spec get_app_name(Path.t()) :: Macro.t()
  def get_app_name(filepath) do
    if Inputs.exists?(filepath) do
      ast = Parse.ast(filepath)
      {_, project_block} = Macro.prewalk(ast, [], &extract_project_block/2)
      {_, app_name} = Macro.prewalk(project_block, [], &extract_app_name/2)
      binarize_app_name(app_name, ast, [])
    end
  end

  defp binarize_app_name(app_name, _, _) when is_binary(app_name), do: app_name
  defp binarize_app_name(app_name, _, _) when is_atom(app_name), do: Atom.to_string(app_name)

  defp binarize_app_name({:@, _, [{attr, _, _}]}, ast, seen) do
    unless attr in seen do
      ast
      |> Macro.prewalk([], fn
        {:@, _, [{^attr, _, [name]}]}, [] -> {[], name}
        node, acc -> {node, acc}
      end)
      |> elem(1)
      |> binarize_app_name(ast, [attr | seen])
    end
  end

  defp binarize_app_name(app_name, _, _), do: app_name

  defp extract_project_block({:def, _, [{:project, _, _}, [do: block]]} = ast, _) do
    {ast, block}
  end

  defp extract_project_block(ast, acc) do
    {ast, acc}
  end

  defp extract_app_name(ast, acc) do
    # Only extract the first app name found, don't overwrite with subsequent ones
    if acc == [] && Keyword.keyword?(ast) && Keyword.get(ast, :app) do
      {ast, Keyword.get(ast, :app)}
    else
      {ast, acc}
    end
  end

  @doc "Return the configured project root or an empty prefix when unset."
  @spec get_root() :: Path.t()
  def get_root do
    root = Sobelow.get_env(:root)
    if is_nil(root), do: "", else: root
  end
end
