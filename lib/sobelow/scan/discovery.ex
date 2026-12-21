defmodule Sobelow.Scan.Discovery do
  @moduledoc false

  alias Sobelow.Parse
  alias Sobelow.Parse.Calls
  alias Sobelow.Parse.Flow
  alias Sobelow.Parse.Metadata
  alias Sobelow.Parse.Source
  alias Sobelow.Program.Script
  alias Sobelow.Registry
  alias Sobelow.Scan
  alias Sobelow.Scan.{Inputs, Packed, SourceTree}
  alias Sobelow.Utils

  @doc """
  Discover source and template inputs, resolve routers and prepare the active project checks.
  """
  @spec prepare(Path.t(), [module()]) :: map()
  def prepare(project_root, categories) do
    app_name = Utils.get_app_name(project_root <> "mix.exs")
    if !is_binary(app_name), do: file_error()

    # Older Phoenix apps split sources and templates between web/ and lib/.
    web = project_root <> "web"
    lib = project_root <> "lib"
    # Include unresolved links so SourceTree can report missing targets.
    roots = if web_root?(web), do: [web, lib], else: [lib]
    allowed = categories -- Sobelow.get_ignored()
    {sources, templates} = roots |> Enum.map(&SourceTree.list/1) |> Enum.unzip()
    source_paths = Enum.concat(sources)

    extra_paths =
      if Sobelow.get_env(:include_scripts) do
        ["scripts", "priv"]
        |> Enum.map(&(project_root <> &1))
        |> Enum.flat_map(fn path ->
          {files, _} = SourceTree.list(path, optional: true, templates: false)
          files
        end)
      else
        []
      end

    if source_paths == [] and extra_paths == [] and not Scan.next?() do
      raise Sobelow.ScanError,
            "No source files were found under the scan root. Check --root and source path options."
    end

    # Prepare metadata before checks emit findings. Ignoring every source is
    # a valid selection, not the same as discovering no sources at all.
    source_files = get_meta_files(source_paths)
    template_meta_files = get_meta_templates(Enum.concat(templates))
    default_router = if web in roots, do: Path.join(web, "router.ex")
    {routers, endpoints} = get_phoenix_files(source_files, default_router)
    ignored_checks = if routers == [], do: no_router(), else: []
    files = source_files ++ get_meta_files(extra_paths)

    {files, templates} =
      if Sobelow.code_flows?(),
        do:
          Scan.protect(project_root, :flow, {files, template_meta_files}, fn ->
            Flow.attach(files, template_meta_files)
          end),
        else: {files, template_meta_files}

    %{
      app_name: app_name,
      allowed: allowed,
      ignored_checks: ignored_checks,
      files: files,
      templates: templates,
      routers: routers,
      endpoints: endpoints
    }
  end

  defp web_root?(path) do
    case Inputs.lstat(path) do
      {:ok, %{type: type}} -> type in [:directory, :symlink]
      {:error, :enoent} -> false
      _ -> true
    end
  end

  # CLI options use strings; config files can use atoms.
  defp router_disabled?, do: Sobelow.get_env(:router) in [:none, ":none"]

  defp get_phoenix_files(files, default) do
    routers = for file <- files, file.router?, do: file.file_path
    endpoints = for file <- files, file.is_endpoint?, do: file.file_path

    additional =
      case Sobelow.get_env(:router) do
        disabled when disabled in [:none, ":none"] -> []
        fallback when fallback in [nil, ""] -> router_path(default, false)
        explicit -> router_path(explicit, true)
      end

    {Enum.uniq(routers ++ additional), endpoints}
  end

  defp router_path(nil, _), do: []

  defp router_path(path, explicit?) do
    file = if explicit?, do: Path.expand(path, Sobelow.get_env(:root)), else: Path.expand(path)
    ignored? = Scan.ignored_file?(file, Sobelow.get_env(:ignored_files) || [])
    exists? = Inputs.regular?(file)

    if exists? or (explicit? and Scan.next?()) do
      Scan.discover([file], fn _ -> ignored? end)

      if not exists? do
        Scan.record(file, :unreadable, "Could not read requested router #{file}")
      end
    end

    if exists? and not ignored?, do: [file], else: []
  end

  defp get_meta_templates(paths) do
    ignored_files = Sobelow.get_env(:ignored_files)

    paths
    |> Sobelow.Scan.discover(&Scan.ignored_file?(&1, ignored_files || []))
    |> Enum.reject(&Scan.ignored_file?(&1, ignored_files || []))
    |> Sobelow.Snapshot.prepare(:template, fn path ->
      Scan.protect(path, :template, nil, fn -> get_template_meta(path) end)
    end)
    |> Enum.reject(&is_nil/1)
    |> Map.new()
  end

  defp get_template_meta(filename) do
    meta_funs = Parse.get_meta_template_funs(filename)
    raw = meta_funs.raw
    ast = meta_funs.ast
    filename = Utils.normalize_path(filename)

    {
      filename,
      %{
        filename: filename,
        raw: raw,
        ast: [ast],
        controller?: false
      }
    }
  end

  defp get_meta_files(paths) do
    ignored_files = Sobelow.get_env(:ignored_files)

    paths
    |> Scan.discover(&Scan.ignored_file?(&1, ignored_files || []))
    |> Enum.reject(&Scan.ignored_file?(&1, ignored_files || []))
    |> Sobelow.Snapshot.prepare(:metadata, fn path ->
      Scan.protect(path, :source, nil, fn -> get_file_meta(path) end)
    end)
    |> Enum.reject(&is_nil/1)
  end

  defp get_file_meta(filename) do
    file =
      Source.prepare(filename, fn ast ->
        index = Sobelow.Lexical.index(filename, ast, :compact)
        file_metadata(filename, ast, index)
      end)

    if Scan.next?() and is_integer(file.capture_limit) do
      Scan.diagnostic(%{
        file: filename,
        line: file.capture_limit,
        status: :analysis_limit,
        limit: :capture_arity,
        value: Calls.max_capture_arity(),
        message:
          "#{filename}:#{file.capture_limit} Capture arity exceeds #{Calls.max_capture_arity()}"
      })
    end

    %{file | scan_contexts: Enum.map(file.scan_contexts, &lazy/1)}
  end

  # Preserve [] for the empty-project decision. Open each nonempty group in
  # the worker enumerating it, after the cross-file pass has finished.
  defp lazy(%{functions: %Packed{} = packed} = context) do
    %{context | functions: Stream.flat_map([packed], &Packed.read/1)}
  end

  defp lazy(context), do: context

  defp pack(%{functions: []} = context), do: context
  defp pack(context), do: %{context | functions: Packed.new(context.functions)}

  defp file_metadata(filename, ast, index) do
    {meta_funs, contexts, facts} = Metadata.file_facts(ast)
    use_funs = meta_funs.use_funs
    import_funs = meta_funs.import_funs

    lexical = index.scopes

    skips = Metadata.function_skips(ast)

    definitions =
      if Sobelow.code_flows?(),
        do: Flow.definitions(ast, Utils.normalize_path(filename), lexical),
        else: []

    scan_contexts =
      Enum.map(contexts, fn context ->
        functions =
          context.def_funs
          |> Enum.filter(&Metadata.definition_key/1)
          |> Enum.map(fn fun ->
            key = Metadata.definition_key(fun)

            annotated =
              case Map.get(skips, key) do
                nil -> fun
                checks -> {fun, checks}
              end

            {annotated, Map.get(lexical, key)}
          end)

        %{
          functions: functions,
          controller?: Utils.controller?(context.use_funs),
          imports_ecto_sql?: Utils.imports?(context.import_funs, [:Ecto, :Adapters, :SQL]),
          ecto_repo?: Utils.uses?(context.use_funs, [:Ecto, :Repo])
        }
      end)

    scan_contexts =
      if Scan.next?() and Path.extname(filename) == ".exs" do
        Script.contexts(ast, index.calls) ++ scan_contexts
      else
        scan_contexts
      end

    %{
      filename: Utils.normalize_path(filename),
      file_path: Path.expand(filename),
      scan_contexts: if(Scan.next?(), do: Enum.map(scan_contexts, &pack/1), else: scan_contexts),
      flow_definitions: Flow.prepare(definitions),
      decoder?: facts.decoder?,
      tls_options?: facts.tls_options?,
      capture_limit: facts.capture_limit,
      signatures:
        Map.new(definitions, fn definition ->
          {definition.definition_key, Map.take(definition, [:module, :name, :arity, :visibility])}
        end),
      controller?: Utils.controller?(use_funs),
      router?: Utils.router?(use_funs),
      is_endpoint?: Utils.endpoint?(use_funs),
      # An unqualified `query/3` only means Ecto's if the file imported it, and an
      # unqualified `query/1` only means a repo's if the file is one. Without that
      # evidence a bare `query(...)` is somebody's own function.
      imports_ecto_sql?: Utils.imports?(import_funs, [:Ecto, :Adapters, :SQL]),
      ecto_repo?: Utils.uses?(use_funs, [:Ecto, :Repo])
    }
  end

  defp no_router do
    message = """
    WARNING: Sobelow cannot find the router. If this is a Phoenix application
    please use the `--router` flag to specify the router's location.
    """

    if !router_disabled?(), do: Scan.warn(message, :missing_router)

    Sobelow.Config |> Registry.checks() |> Registry.with_input(:router)
  end

  defp file_error do
    if Scan.next?() do
      raise Sobelow.ScanError,
            "Expected a mix.exs with a readable app name. For an umbrella, use --workspace."
    end

    message = """
    This does not appear to be a Phoenix application. If this is an Umbrella application,
    each application should be scanned separately.
    """

    raise Sobelow.ScanError, message
  end
end
