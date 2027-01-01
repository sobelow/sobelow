defmodule Sobelow.Request do
  @moduledoc """
  Input to `Sobelow.scan/1`. All paths are resolved from `root`. The library
  does not load `.sobelow-conf`, run the target, check for updates or write files.

  `workspace` selects conventional umbrella children under `apps/*/mix.exs`.
  `only` and `ignore` contain category or check names. `skip` opts into inline
  annotations and historical `.sobelow-skips` entries. `threshold` selects the
  displayed findings. `exit` evaluates all unsuppressed findings independently.
  `strict` makes incomplete coverage an error in the returned CI decision.
  Both levels accept `:low`, `:medium` or `:high`. The default `exit: false`
  disables the finding threshold. Empty and failed scans still return 2.

  Set `router: :none` to suppress a missing-router warning. Automatically
  discovered routers still run. Set `include_mix_tasks: true`
  or `include_scripts: true` to expand discovery. Exclude individual paths
  with `ignore_files`. Supply a reviewed `baseline` path independently from
  `skip`. The optional `as_of` date overrides the UTC date for review expiry.
  Use `snapshot: true` for file-local reuse or `incremental: true` for
  dependency-aware reuse. Pass the corresponding cache from a previous
  report in place of `true`. These modes are mutually exclusive.
  With `incremental`, `max_cache_bytes` limits the returned cache. For
  any scan, `timeout_ms` limits analysis time. Both default to `:infinity`.
  The cross-file ETF check bounds work per request entry with
  `etf_depth` (5, max 32), `etf_clauses` (12, max 64),
  `etf_evaluations` and `etf_branches` (256 each, max 4096).
  Each accepts a positive integer. Reaching a bound leaves coverage partial.
  Pass trusted, precompiled `Sobelow.RulePack` modules in `rule_packs`.

      request = %Sobelow.Request{root: ".", only: ["Traversal"], exit: :high}
      {:ok, report} = Sobelow.scan(request)
      report.exit_status
  """

  alias Sobelow.Parse.UncheckedTerms.{Budgets, Limits}
  alias Sobelow.{Registry, ScanError}

  @budgets Budgets.keys()
  @defaults Budgets.defaults()

  defstruct root: ".",
            baseline: nil,
            workspace: false,
            snapshot: false,
            incremental: false,
            max_cache_bytes: :infinity,
            timeout_ms: :infinity,
            etf_depth: @defaults.etf_depth,
            etf_clauses: @defaults.etf_clauses,
            etf_evaluations: @defaults.etf_evaluations,
            etf_branches: @defaults.etf_branches,
            as_of: nil,
            only: [],
            ignore: [],
            ignore_files: [],
            rule_packs: [],
            include_mix_tasks: false,
            include_scripts: false,
            router: nil,
            skip: false,
            strict: false,
            threshold: :low,
            exit: false

  @typedoc "Minimum confidence for displaying a result or failing a scan."
  @type level :: :low | :medium | :high

  @typedoc "Scan settings, including optional caches returned by an earlier scan."
  @type t :: %__MODULE__{
          root: Path.t(),
          baseline: Path.t() | nil,
          workspace: boolean(),
          snapshot: boolean() | Sobelow.Snapshot.t(),
          incremental: boolean() | Sobelow.Incremental.t(),
          max_cache_bytes: non_neg_integer() | :infinity,
          timeout_ms: non_neg_integer() | :infinity,
          etf_depth: pos_integer(),
          etf_clauses: pos_integer(),
          etf_evaluations: pos_integer(),
          etf_branches: pos_integer(),
          as_of: Date.t() | nil,
          only: [String.t()],
          ignore: [String.t()],
          ignore_files: [Path.t()],
          rule_packs: [module()],
          include_mix_tasks: boolean(),
          include_scripts: boolean(),
          router: Path.t() | :none | nil,
          skip: boolean(),
          strict: boolean(),
          threshold: level(),
          exit: false | level()
        }
  @levels [:low, :medium, :high]

  # The same built-in and external rule selection is reused for each project.
  @typedoc false
  @type selection :: %{
          categories: [module()],
          rules: [module()],
          external: [Sobelow.RulePack.Registry.rule()]
        }

  @doc false
  @spec new!(t() | keyword()) :: t()
  def new!(input), do: elem(prepare!(input), 0)

  @doc false
  @spec prepare!(t() | keyword()) :: {t(), selection()}
  def prepare!(input) do
    request = validate!(input)
    {request, select!(request)}
  end

  @doc false
  @spec validate!(t() | keyword()) :: t()
  def validate!(%__MODULE__{} = request) do
    for {key, value} <- Map.from_struct(request) do
      unless valid?(key, value), do: raise(ScanError, "Invalid scan option #{key}")
    end

    if request.snapshot != false and request.incremental != false,
      do: raise(ScanError, "Choose either snapshot or incremental")

    if request.max_cache_bytes != :infinity and request.incremental == false,
      do: raise(ScanError, "max_cache_bytes requires incremental")

    request
  end

  def validate!(opts) when is_list(opts) do
    unless Keyword.keyword?(opts) and Keyword.keys(opts) == Enum.uniq(Keyword.keys(opts)) do
      raise ScanError, "Expected a keyword list with unique options"
    end

    defaults = %__MODULE__{}

    for {key, _} <- opts, not Map.has_key?(Map.from_struct(defaults), key) do
      raise ScanError, "Unknown scan option #{key}"
    end

    validate!(struct!(defaults, opts))
  end

  def validate!(_), do: raise(ScanError, "Expected a Sobelow.Request or keyword options")

  @doc false
  @spec select!(t()) :: selection()
  def select!(request) do
    unless File.dir?(request.root), do: raise(ScanError, "Scan root is not a directory")

    external = Sobelow.RulePack.Registry.register!(request.rule_packs)
    validate_names!(request, external)
    selected_external = Sobelow.RulePack.Registry.select(external, request.only, request.ignore)
    selected = Registry.selection(request.only, request.ignore)

    if selected.rules == [] and selected_external == [],
      do: raise(ScanError, "Scan options select no active checks")

    Map.put(selected, :external, selected_external)
  end

  defp valid?(:snapshot, value),
    do: is_boolean(value) or match?(%Sobelow.Snapshot{projects: p} when is_map(p), value)

  defp valid?(:incremental, value),
    do: is_boolean(value) or match?(%Sobelow.Incremental{projects: p} when is_map(p), value)

  defp valid?(:max_cache_bytes, value),
    do: value == :infinity or (is_integer(value) and value >= 0)

  defp valid?(:timeout_ms, value), do: value == :infinity or value in 0..4_294_967_295
  defp valid?(key, value) when key in @budgets, do: Limits.valid?(key, value)

  defp valid?(:as_of, value), do: is_nil(value) or match?(%Date{}, value)
  defp valid?(:baseline, value), do: is_nil(value) or path?(value)
  defp valid?(:root, value), do: path?(value)
  defp valid?(:router, value), do: value in [nil, :none] or path?(value)
  defp valid?(:threshold, value), do: value in @levels
  defp valid?(:exit, value), do: value in [false | @levels]
  defp valid?(:ignore_files, value), do: is_list(value) and Enum.all?(value, &path?/1)

  defp valid?(key, value) when key in [:only, :ignore],
    do: is_list(value) and Enum.all?(value, &is_binary/1)

  defp valid?(:rule_packs, value), do: is_list(value) and Enum.all?(value, &is_atom/1)
  defp valid?(_, value), do: is_boolean(value)

  defp validate_names!(request, external) do
    for {key, names, known?} <- [
          {:only, request.only, &Registry.active?/1},
          {:ignore, request.ignore, &Registry.lookup/1}
        ],
        name <- names do
      unless known?.(name) || Sobelow.RulePack.Registry.known?(external, name),
        do: raise(ScanError, "Invalid scan option #{key}")
    end
  end

  defp path?(path), do: is_binary(path) and path != "" and not String.contains?(path, <<0>>)
end
