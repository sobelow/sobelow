defmodule Sobelow.Config do
  @moduledoc """
  # Configuration

  Submodules contained within this vulnerability type
  are related to common insecurities found in how
  Phoenix applications are configured.

  This can include things like missing headers,
  insecure cookies, and more.

  If you wish to learn more about the specific vulnerabilities
  found within the Configuration category, you may run the
  following commands to find out more:

            $ mix sobelow -d Config.CSP
            $ mix sobelow -d Config.CSRF
            $ mix sobelow -d Config.CSRFRoute
            $ mix sobelow -d Config.CSWH
            $ mix sobelow -d Config.Headers
            $ mix sobelow -d Config.Secrets
            $ mix sobelow -d Config.HTTPS
            $ mix sobelow -d Config.HSTS
            $ mix sobelow -d Config.TLSVerify
            $ mix sobelow -d Config.WeakTLS

  Configuration checks of all types can be ignored with the
  following command:

      $ mix sobelow -i Config
  """

  alias Sobelow.Finding
  alias Sobelow.Parse
  alias Sobelow.Registry
  alias Sobelow.Scan.Inputs

  @submodules Sobelow.Registry.checks(__MODULE__)

  use Sobelow.FindingType
  @skip_files ["dev.exs", "test.exs", "dev.secret.exs", "test.secret.exs"]

  @doc """
  Run each selected configuration check on its routers, endpoints, settings or source files.
  """
  @spec fetch(Path.t(), [Path.t()], [Path.t()], [map()]) :: :ok
  def fetch(root, router, endpoints, files \\ []) do
    __MODULE__
    |> Sobelow.allowed_checks(@submodules)
    |> inputs(root, router, endpoints, files)
    |> Enum.each(fn {mod, args} -> apply(mod, :run, args) end)
  end

  @doc false
  @spec inputs([module()], Path.t(), [Path.t()], [Path.t()], [map()]) :: [{module(), list()}]
  def inputs(allowed, root, router, endpoints, files) do
    ignored_files = Sobelow.get_env(:ignored_files) || []

    dir_path = root <> "config/"

    configs =
      case Inputs.ls(dir_path) do
        {:ok, files} ->
          files
          |> Enum.filter(&(Path.extname(&1) == ".exs"))
          |> Enum.map(&(dir_path <> &1))
          |> Sobelow.Scan.discover(&(not want_to_scan?(&1, ignored_files)))
          |> Enum.filter(&want_to_scan?(&1, ignored_files))
          |> Enum.map(&Path.basename/1)

        {:error, :enoent} ->
          # A trailing slash would follow a dangling directory link even with lstat.
          path = Path.join(root, "config")

          if Inputs.lstat(path) != {:error, :enoent} do
            Sobelow.Scan.discover([path], &Sobelow.Scan.ignored_file?(&1, ignored_files))

            Sobelow.Scan.record(
              path,
              :unreadable,
              "Could not read configuration directory #{path}"
            )
          end

          []

        {:error, reason} ->
          Sobelow.Scan.warn(
            "Could not read #{dir_path}: #{:file.format_error(reason)}; skipping config files.",
            :unreadable,
            dir_path
          )

          []
      end

    Enum.flat_map(allowed, fn mod ->
      case Registry.input(mod) do
        :router -> Enum.map(router, &{mod, [relative_path(&1, root)]})
        :endpoint -> Enum.map(endpoints, &{mod, [relative_path(&1, root)]})
        :tls -> [{mod, [dir_path, configs, files]}]
        :config -> if Inputs.dir?(dir_path), do: [{mod, [dir_path, configs]}], else: []
      end
    end)
  end

  defp want_to_scan?(conf, ignored_files) do
    Path.basename(conf) not in @skip_files and not Sobelow.Scan.ignored_file?(conf, ignored_files)
  end

  defp relative_path(path, root) do
    path = Path.relative_to(path, Path.expand(root))

    case Path.type(path) do
      :absolute -> path
      _ -> root <> path
    end
  end

  @doc "Return matching configuration entries or an empty list for a missing file."
  @spec get_configs_by_file(atom(), Path.t()) :: [{Macro.t(), atom(), Macro.t()}]
  def get_configs_by_file(secret, file) do
    if Inputs.exists?(file) do
      get_configs(secret, file)
    else
      []
    end
  end

  @doc "List the router pipelines, including those with skip annotations."
  @spec get_pipelines(Path.t()) :: [Macro.t()]
  def get_pipelines(filepath) do
    filepath
    |> get_pipelines_with_skips()
    |> Enum.map(fn {pipeline, _skips} -> pipeline end)
  end

  @doc "Keep pipelines eligible for this check after category and rule skips."
  @spec get_unskipped_pipelines(Path.t(), module()) :: [Macro.t()]
  def get_unskipped_pipelines(filepath, check_mod) do
    filepath
    |> get_pipelines_with_skips()
    |> Enum.reject(fn {_pipeline, skips} -> skipped?(skips, check_mod) end)
    |> Enum.map(fn {pipeline, _skips} -> pipeline end)
  end

  @doc false
  @spec pipeline_findings(Path.t(), module(), (Macro.t() -> Sobelow.Finding.t() | nil | false)) ::
          [Sobelow.Finding.t()]
  def pipeline_findings(filepath, check, evaluate) do
    for {pipeline, skips} <- get_pipelines_with_skips(filepath),
        result = evaluate.(pipeline) do
      if skipped?(skips, check), do: %{result | suppression: :inline}, else: result
    end
  end

  @doc "Report missing pipeline protections at the original pipeline declaration."
  @spec pipeline_findings(Path.t(), module(), String.t(), :csrf | :headers) :: [Finding.t()]
  def pipeline_findings(filepath, check, type, kind) do
    finding = Finding.init(type, Sobelow.Utils.normalize_path(filepath), :high)

    pipeline_findings(filepath, check, fn {:pipeline, _, [name, _]} = pipeline ->
      if vuln_pipeline?(pipeline, kind) do
        %{
          finding
          | vuln_source: name,
            vuln_line_no: Parse.get_fun_line(pipeline),
            vuln_col_no: Parse.get_fun_column(pipeline),
            fun_source: pipeline,
            fun_name: name,
            attributes: %{pipeline: name}
        }
      end
    end)
  end

  @doc false
  @spec get_pipelines_with_skips(Path.t()) :: [{Macro.t(), [String.t()]}]
  def get_pipelines_with_skips(filepath) do
    Sobelow.Scan.fetch({:pipelines, Path.expand(filepath), Sobelow.get_env(:skip)}, fn ->
      filepath |> Parse.ast() |> Parse.get_pipelines_with_skips()
    end)
  end

  # A pipeline skip matches either the specific check (`Config.CSRF`) or the
  # parent module (`Config`), which suppresses every Config check on that
  # pipeline. This mirrors `-i Config`, which drops the whole Config group.
  defp skipped?(skips, check_mod) do
    Sobelow.get_env(:skip) &&
      Enum.any?(skips, fn skip ->
        mod = Sobelow.get_mod(skip)
        mod == check_mod || mod == __MODULE__
      end)
  end

  @doc "Select direct plug declarations from a pipeline body."
  @spec get_plug_list(Macro.t()) :: [Macro.t()]
  def get_plug_list(block) do
    case block do
      {:__block__, _, list} -> list
      {_, _, _} = list -> [list]
      _ -> []
    end
    |> Enum.filter(fn
      {:plug, _, _} -> true
      _ -> false
    end)
  end

  @doc """
  Check whether a session pipeline lacks CSRF protection or an HTML pipeline lacks secure
  headers.
  """
  @spec vuln_pipeline?(Macro.t(), :csrf | :headers) :: boolean()
  def vuln_pipeline?({:pipeline, _, [_name, [do: block]]}, :csrf) do
    plugs = get_plug_list(block)
    has_csrf? = Enum.any?(plugs, &plug?(&1, :protect_from_forgery))
    has_session? = Enum.any?(plugs, &plug?(&1, :fetch_session))

    has_session? and not has_csrf?
  end

  def vuln_pipeline?({:pipeline, _, [_name, [do: block]]}, :headers) do
    plugs = get_plug_list(block)
    has_headers? = Enum.any?(plugs, &plug?(&1, :put_secure_browser_headers))

    !has_headers? and
      Enum.any?(plugs, fn plug ->
        accepts = get_plug_accepts(plug)
        is_list(accepts) and "html" in accepts
      end)
  end

  @doc "Read an accepts declaration, expanding a literal word sigil when present."
  @spec get_plug_accepts(Macro.t()) :: Macro.t()
  def get_plug_accepts({:plug, _, [:accepts, {:sigil_w, _, opts}]}), do: parse_accepts(opts)
  def get_plug_accepts({:plug, _, [:accepts, accepts]}), do: accepts
  def get_plug_accepts(_), do: []

  @doc "Split a literal accepts sigil into formats. Dynamic expressions yield an empty list."
  @spec parse_accepts(Macro.t()) :: [String.t()]
  def parse_accepts([{:<<>>, _, [accepts]}, []]) when is_binary(accepts),
    do: String.split(accepts)

  def parse_accepts(_), do: []

  @doc "Match a plug declaration by name with or without options."
  @spec plug?(Macro.t(), atom()) :: boolean()
  def plug?({:plug, _, [type]}, type), do: true
  def plug?({:plug, _, [type, _]}, type), do: true
  def plug?(_, _), do: false

  @doc """
  Search configuration key names by substring, reserving secret_key_base for the exact check.
  """
  @spec get_fuzzy_configs(String.t(), Path.t()) :: [{Macro.t(), keyword()}]
  def get_fuzzy_configs(key, filepath) do
    ast = Parse.ast(filepath)
    {_, acc} = Macro.prewalk(ast, [], &extract_fuzzy_configs(&1, &2, key))
    acc
  end

  @doc "Pair each matching config expression with the requested key and its quoted value."
  @spec get_configs(atom(), Path.t()) :: [{Macro.t(), atom(), Macro.t()}]
  def get_configs(key, filepath) do
    ast = Parse.ast(filepath)
    {_, acc} = Macro.prewalk(ast, [], &extract_configs(&1, &2, key))
    acc
  end

  @doc false
  @spec effective_app_configs(Path.t()) :: [keyword()]
  def effective_app_configs(filepath) do
    filepath
    |> settings()
    |> Enum.reject(&unrelated_app_config?/1)
    |> Enum.map(fn {_group, options} -> options end)
  end

  # Retain the historical app-level transport form, but unrelated app settings
  # must not become a separate endpoint with HTTPS disabled.
  defp unrelated_app_config?({{_app, nil}, options}) do
    not (Keyword.has_key?(options, :https) or Keyword.has_key?(options, :force_ssl))
  end

  defp unrelated_app_config?({{_app, module}, _options}), do: not transport_module?(module)

  defp transport_module?(nil), do: true
  defp transport_module?(module), do: List.last(module) == :Endpoint

  @doc false
  @spec effective_endpoint_config(atom(), Path.t(), [atom()]) :: {:ok, Macro.t()} | :error
  def effective_endpoint_config(key, filepath, endpoint_module) do
    if Inputs.regular?(filepath) do
      endpoint_module = module_parts(endpoint_module)

      filepath
      |> settings()
      |> Enum.find_value(:error, fn
        {{_app, ^endpoint_module}, options} -> Keyword.fetch(options, key)
        _ -> nil
      end)
    else
      :error
    end
  end

  defp settings(filepath) do
    Sobelow.Scan.fetch({:settings, Path.expand(filepath), Sobelow.get_env(:app_name)}, fn ->
      filepath |> Parse.ast() |> effective_configs(%{}, false)
    end)
  end

  defp effective_configs({:config, _, opts}, groups, conditional?) when is_list(opts) do
    case app_config(opts) do
      {app, module, options} ->
        if scanned_app?(app) do
          options =
            if conditional?,
              do: Enum.map(options, fn {key, _} -> {key, {:__sobelow_unknown__, [], []}} end),
              else: options

          Map.update(groups, {app, module}, options, &merge_options(&1, options))
        else
          groups
        end

      nil ->
        groups
    end
  end

  defp effective_configs({kind, _, args}, groups, conditional?) when is_list(args) do
    conditional? =
      conditional? or kind in [:if, :unless, :case, :cond, :for, :with, :try, :fn, :def, :defp]

    effective_configs(args, groups, conditional?)
  end

  defp effective_configs(nodes, groups, conditional?) when is_list(nodes),
    do: Enum.reduce(nodes, groups, &effective_configs(&1, &2, conditional?))

  defp effective_configs({_key, value}, groups, conditional?),
    do: effective_configs(value, groups, conditional?)

  defp effective_configs(_, groups, _conditional?), do: groups

  defp app_config([app, options]) when is_atom(app) and is_list(options) do
    if Keyword.keyword?(options), do: {app, nil, options}
  end

  defp app_config([app, {:__aliases__, _, module}, options])
       when is_atom(app) and is_list(module) and is_list(options) do
    if Keyword.keyword?(options), do: {app, module_parts(module), options}
  end

  defp app_config(_), do: nil

  defp module_parts([:"Elixir" | parts]), do: parts
  defp module_parts(parts), do: parts

  defp merge_options(previous, current) do
    Keyword.merge(previous, current, fn _key, old, new ->
      if is_list(old) and is_list(new) and Keyword.keyword?(old) and Keyword.keyword?(new),
        do: merge_options(old, new),
        else: new
    end)
  end

  @doc false
  @spec setting_status(Macro.t()) :: :disabled | :enabled | :unknown
  def setting_status(value) when value in [false, nil], do: :disabled
  def setting_status(true), do: :enabled

  def setting_status(value) when is_list(value) do
    if Keyword.keyword?(value), do: :enabled, else: :unknown
  end

  def setting_status(_), do: :unknown

  @doc false
  @spec hsts_status(Macro.t()) :: :disabled | :enabled | :unknown
  def hsts_status(value) do
    case setting_status(value) do
      :enabled when is_list(value) ->
        case Keyword.get(value, :hsts, true) do
          false -> :disabled
          true -> :enabled
          _ -> :unknown
        end

      status ->
        status
    end
  end

  @doc false
  # `https` and `force_ssl` apply to the application being scanned. A setting
  # for another OTP app or an unrelated named module must not satisfy them.
  # Keep the historical two-argument `config :app, key: value` form too.
  @spec get_app_configs(atom(), Path.t()) :: [{Macro.t(), atom(), Macro.t()}]
  def get_app_configs(key, filepath), do: scoped_configs(key, filepath, &transport_module?/1)

  @doc false
  @spec get_endpoint_configs(atom(), Path.t(), [atom()]) :: [{Macro.t(), atom(), Macro.t()}]
  def get_endpoint_configs(key, filepath, endpoint_module) do
    endpoint_module = module_parts(endpoint_module)

    if Inputs.regular?(filepath),
      do: scoped_configs(key, filepath, &(&1 == endpoint_module)),
      else: []
  end

  defp scoped_configs(key, filepath, selected?) do
    {_, matches} =
      Macro.prewalk(Parse.ast(filepath), [], fn
        {:config, _, args} = node, acc ->
          with {app, module, options} <- app_config(args),
               true <- selected?.(module) and scanned_app?(app),
               {:ok, value} <- Keyword.fetch(options, key) do
            {node, [{node, key, value} | acc]}
          else
            _ -> {node, acc}
          end

        node, acc ->
          {node, acc}
      end)

    matches
  end

  defp scanned_app?(app) do
    case Sobelow.get_env(:app_name) do
      nil -> true
      name -> Atom.to_string(app) == name
    end
  end

  @doc false
  @spec enabled_config?({Macro.t(), atom(), Macro.t()}) :: boolean()
  def enabled_config?({_, _, value}), do: value not in [false, nil]

  @doc false
  @spec hsts_enabled?({Macro.t(), atom(), Macro.t()}) :: boolean()
  def hsts_enabled?({_, _, value}) do
    enabled_config?({nil, nil, value}) and
      (not is_list(value) or
         (Keyword.keyword?(value) and Keyword.get(value, :hsts, true) != false))
  end

  defp extract_fuzzy_configs({:config, _, opts} = ast, acc, key) when is_list(opts) do
    opt = List.last(opts)
    vals = if Keyword.keyword?(opt), do: fuzzy_keyword_get(opt, key), else: nil

    if is_nil(vals) do
      {ast, acc}
    else
      {ast, [{ast, vals} | acc]}
    end
  end

  defp extract_fuzzy_configs(ast, acc, _key) do
    {ast, acc}
  end

  defp extract_configs({:config, _, opts} = ast, acc, key) when is_list(opts) do
    opt = List.last(opts)
    val = if Keyword.keyword?(opt), do: Keyword.get(opt, key), else: nil

    if is_nil(val) do
      {ast, acc}
    else
      {ast, [{ast, key, val} | acc]}
    end
  end

  defp extract_configs(ast, acc, _key) do
    {ast, acc}
  end

  defp fuzzy_keyword_get(opt, key) do
    keys = Keyword.keys(opt)

    Enum.map(keys, fn k ->
      if is_atom(k) && k != :secret_key_base do
        s = Atom.to_string(k) |> String.downcase()
        if String.contains?(s, key), do: {k, Keyword.get(opt, k)}
      end
    end)
    |> Enum.reject(&is_nil/1)
  end

  @doc "Read the last literal version attribute without evaluating the Mix project."
  @spec get_version(Path.t()) :: String.t() | []
  def get_version(filepath) do
    ast = Parse.ast(filepath)
    {_, acc} = Macro.prewalk(ast, [], &get_version(&1, &2))
    acc
  end

  @doc "Update the version accumulator when a module attribute contains a literal string."
  @spec get_version(Macro.t(), String.t() | []) :: {Macro.t(), String.t() | []}
  def get_version({:@, _, [{:version, _, [vsn]}]}, _acc) when is_binary(vsn), do: {vsn, vsn}
  def get_version(ast, acc), do: {ast, acc}

  @doc "Return the CLI overview of configuration checks."
  @spec details() :: String.t()
  def details do
    @moduledoc
  end
end
