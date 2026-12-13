defmodule Sobelow.Scan.Discovery do
  @moduledoc false

  alias Sobelow.Parse
  alias Sobelow.Parse.Calls
  alias Sobelow.Parse.Flow
  alias Sobelow.Parse.Metadata
  alias Sobelow.Program.Script
  alias Sobelow.Scan
  alias Sobelow.Utils

  def prepare(project_root, categories) do
    app_name = Utils.get_app_name(project_root <> "mix.exs")
    if !is_binary(app_name), do: file_error()

    # Older Phoenix apps split sources between web/ and lib/.
    phx_post_1_2? = !File.dir?(project_root <> "web")

    lib_root =
      if phx_post_1_2? do
        project_root <> "lib"
      else
        project_root <> "web"
      end

    ignored = Sobelow.get_ignored()
    allowed = categories -- ignored

    source_paths = Utils.all_files(lib_root)

    {lib_paths, tmp_default_router} =
      if phx_post_1_2?,
        do: {[], ""},
        else: {Utils.all_files(project_root <> "lib"), project_root <> "/web/router.ex"}

    extra_paths =
      if Sobelow.get_env(:include_scripts) do
        ["scripts", "priv"]
        |> Enum.map(&(project_root <> &1))
        |> Enum.filter(&File.dir?/1)
        |> Enum.flat_map(&Utils.all_files/1)
      else
        []
      end

    if source_paths == [] and lib_paths == [] and extra_paths == [] and not Scan.next?() do
      raise Sobelow.ScanError,
            "No source files were found under the scan root. Check --root and source path options."
    end

    # Prepare metadata before checks emit findings. Ignoring every source is
    # a valid selection, not the same as discovering no sources at all.
    root_meta_files = get_meta_files(source_paths)
    template_meta_files = get_meta_templates(lib_root)
    libroot_meta_files = get_meta_files(lib_paths)
    extra_meta_files = get_meta_files(extra_paths)
    default_router = get_router(tmp_default_router, phx_post_1_2?)

    {routers, endpoints} =
      get_phoenix_files(root_meta_files ++ libroot_meta_files, default_router)

    ignored_checks = if routers == [], do: no_router(), else: []
    files = root_meta_files ++ libroot_meta_files ++ extra_meta_files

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

  # CLI options use strings; config files can use atoms.
  defp router_disabled?, do: Sobelow.get_env(:router) in [:none, ":none"]

  defp get_router(tmp_default_router, phx_post_1_2?) do
    if router_disabled?() do
      ""
    else
      do_get_router(tmp_default_router, phx_post_1_2?)
    end
  end

  defp do_get_router("", true) do
    case Sobelow.get_env(:router) do
      nil -> ""
      "" -> ""
      router -> Path.expand(router, Sobelow.get_env(:root))
    end
  end

  defp do_get_router(tmp_default_router, _) do
    case Sobelow.get_env(:router) do
      nil -> Path.expand(tmp_default_router)
      "" -> Path.expand(tmp_default_router)
      router -> Path.expand(router, Sobelow.get_env(:root))
    end
  end

  defp get_phoenix_files(meta_files, router) do
    phoenix_files = %{
      routers: for(file <- meta_files, file.router?, do: file.file_path),
      endpoints: for(file <- meta_files, file.is_endpoint?, do: file.file_path)
    }

    uniq_phoenix_files =
      if File.exists?(router) do
        ignored? = &Scan.ignored_file?(&1, Sobelow.get_env(:ignored_files) || [])
        Scan.discover([router], ignored?)

        if ignored?.(router) do
          phoenix_files
        else
          Map.update!(phoenix_files, :routers, &Enum.uniq(&1 ++ [router]))
        end
      else
        phoenix_files
      end

    {uniq_phoenix_files.routers, uniq_phoenix_files.endpoints}
  end

  defp get_meta_templates(root) do
    ignored_files = Sobelow.get_env(:ignored_files)

    Utils.template_files(root)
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
    # Warn about malformed skip comments once during preparation.
    ast = Parse.ast_with_skip_warnings(filename)
    index = Sobelow.Lexical.index(filename, ast)

    file =
      Sobelow.Snapshot.derive(:metadata, filename, ast, fn ->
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

    file
  end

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
      scan_contexts: scan_contexts,
      flow_definitions: definitions,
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

    [Sobelow.Config.CSRF, Sobelow.Config.CSRFRoute, Sobelow.Config.Headers, Sobelow.Config.CSP]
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
