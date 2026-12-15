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
  Use `snapshot: true` or a previous `Sobelow.Snapshot` for repeated scans.
  Pass trusted, precompiled `Sobelow.RulePack` modules in `rule_packs`.

      request = %Sobelow.Request{root: ".", only: ["Traversal"], exit: :high}
      {:ok, report} = Sobelow.scan(request)
      report.exit_status
  """

  alias Sobelow.{Registry, ScanError}

  defstruct root: ".",
            baseline: nil,
            workspace: false,
            snapshot: false,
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

  @type t :: %__MODULE__{}
  @levels [:low, :medium, :high]

  @doc false
  def new!(input), do: elem(prepare!(input), 0)

  @doc false
  def prepare!(%__MODULE__{} = request) do
    for {key, value} <- Map.from_struct(request) do
      unless valid?(key, value), do: raise(ScanError, "Invalid scan option #{key}")
    end

    unless File.dir?(request.root), do: raise(ScanError, "Scan root is not a directory")

    external = Sobelow.RulePack.Registry.register!(request.rule_packs)
    validate_names!(request, external)
    selected_external = Sobelow.RulePack.Registry.select(external, request.only, request.ignore)
    ignored = Registry.ignored(request.only, request.ignore)

    selected =
      for category <- Registry.categories() -- ignored,
          check <- Registry.checks(category) -- ignored,
          do: check

    if selected == [] and selected_external == [],
      do: raise(ScanError, "Scan options select no active checks")

    {request, selected_external}
  end

  def prepare!(opts) when is_list(opts) do
    unless Keyword.keyword?(opts) and Keyword.keys(opts) == Enum.uniq(Keyword.keys(opts)) do
      raise ScanError, "Expected a keyword list with unique options"
    end

    defaults = %__MODULE__{}

    for {key, _} <- opts, not Map.has_key?(Map.from_struct(defaults), key) do
      raise ScanError, "Unknown scan option #{key}"
    end

    prepare!(struct!(defaults, opts))
  end

  def prepare!(_), do: raise(ScanError, "Expected a Sobelow.Request or keyword options")

  defp valid?(:snapshot, value),
    do: is_boolean(value) or match?(%Sobelow.Snapshot{projects: p} when is_map(p), value)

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
