defmodule Sobelow.Utils do
  @moduledoc false

  alias Sobelow.Parse

  def controller?(uses) do
    has_use_type?(uses, :controller) or phoenix?(uses, :Controller)
  end

  def router?(uses) do
    has_use_type?(uses, :router) or phoenix?(uses, :Router)
  end

  def endpoint?(uses), do: phoenix?(uses, :Endpoint)

  defp phoenix?(uses, module) do
    Enum.any?(uses, fn
      {:use, _, [{:__aliases__, _, [:Phoenix, ^module]} | _]} -> true
      _ -> false
    end)
  end

  def has_use_type?([{:use, _, [_, type]} | _], type), do: true
  def has_use_type?([_ | t], type), do: has_use_type?(t, type)
  def has_use_type?(_, _), do: false

  @doc """
  Whether `uses` contains a `use` of `module`, given as alias segments.

      uses?(use_funs, [:Ecto, :Repo])
  """
  def uses?(uses, module), do: references?(uses, :use, module)

  @doc """
  Whether `imports` contains an `import` of `module`, given as alias segments.
  """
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

  def normalize_path(filename) do
    filename
    |> Path.expand("")
    |> String.replace_prefix("/", "")
  end

  ## File listing
  ## In normal situations, this shouldn't fail. However,
  ## if there is a failure in path or app_name, it could
  ## lead to an issue here. In these situations, the scan
  ## will now proceed normally, but print an error message
  ## for the user.
  def all_files(filepath, _directory \\ "") do
    if File.dir?(filepath) do
      extension = if Sobelow.get_env(:include_scripts), do: "{ex,exs}", else: "ex"

      Path.wildcard(literal_directory(filepath) <> "/**/*." <> extension)
      |> Enum.reject(fn path ->
        !Sobelow.get_env(:include_mix_tasks) &&
          String.contains?("/" <> Path.relative_to(path, filepath), "/mix/tasks/")
      end)
    else
      warning = """
      WARNING: Web directory was not found in the expected location.
      This may be a result of non-standard directory structure, or use
      of an umbrella project. All files in the "lib" directory were
      scanned for vulnerabilities.
      """

      Sobelow.Scan.warn(warning)

      []
    end
  end

  def template_files(filepath, _directory \\ "") do
    if File.dir?(filepath) do
      Path.wildcard(literal_directory(filepath) <> "/**/*.html.{heex,eex}")
    else
      []
    end
  end

  # Only the scanner-supplied suffix is a glob. A project named "[app]"
  # must never discover sources or templates under a sibling named "a".
  defp literal_directory(path) do
    String.replace(path, ["\\", "[", "]", "{", "}", "?", "*"], &("\\" <> &1))
  end

  # Setup Utils
  def get_app_name(filepath) do
    if File.exists?(filepath) do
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

  def get_root do
    root = Sobelow.get_env(:root)
    if is_nil(root), do: "", else: root
  end
end
