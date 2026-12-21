defmodule Sobelow.Verification.Capture do
  @moduledoc false

  alias Sobelow.{Comparison, Engine, Identity, Incremental}
  alias Sobelow.Scan.Inputs
  alias Sobelow.Verification.Result

  @derive {Inspect, only: [:status]}
  defstruct [
    :data,
    :manifest,
    :skips,
    :build,
    :modules,
    :day,
    :status,
    :diagnostics,
    :custom_rules
  ]

  @type t :: %__MODULE__{
          data: map(),
          manifest: Inputs.manifest(),
          skips: map(),
          build: {binary(), [{module(), binary()}]},
          modules: [module()],
          day: Date.t(),
          status: Sobelow.Report.status(),
          diagnostics: [map()],
          custom_rules: [map()]
        }

  @doc "Capture a fresh scan and keep only the evidence needed for verification."
  @spec scan(Sobelow.Request.t()) :: {:ok, t()} | {:error, Result.t()}
  def scan(request) do
    with {:ok, capture, _, _} <- feedback(request), do: {:ok, capture}
  end

  @doc """
  Validate the workspace and capture a consistent report, input manifest and feedback cache.
  """
  @spec feedback(Sobelow.Request.t()) ::
          {:ok, t(), Incremental.t() | nil, map()} | {:error, Result.t()}
  def feedback(request) do
    day = request.as_of || Date.utc_today()

    with {:ok, %{type: :directory}} <- File.lstat(request.root),
         {:ok, {:ok, report}, manifest} <-
           Inputs.capture(request.root, &Engine.scan(%{request | as_of: day}, &1)) do
      with {:ok, capture} <- prepare(request, report, manifest, day) do
        {:ok, capture, report.incremental, report.stats}
      end
    else
      {:ok, {:error, error}, _} ->
        failure(error.reason)

      {:error, reason} when reason in [:unreadable_input, :outside_workspace, :stale_scan] ->
        failure(reason)

      _ ->
        failure(:invalid_workspace)
    end
  rescue
    _ -> failure(:scan_failed)
  end

  defp prepare(request, report, manifest, day) do
    root = Identity.prefixes(report.root)
    diagnostics = Enum.map(report.diagnostics, &diagnostic(&1, root))
    modules = request.rule_packs ++ report.rules

    capture = %__MODULE__{
      data: %{ci_exit: report.exit_status, reviews: Map.delete(report.baseline, :aliases)},
      manifest: manifest,
      skips:
        for(
          {{:read, path}, value} <- manifest,
          Path.basename(path) == ".sobelow-skips",
          into: %{},
          do: {path, value}
        ),
      modules: modules,
      build: build(modules),
      day: day,
      status: report.status,
      custom_rules: report.custom_rule_descriptors,
      diagnostics: diagnostics
    }

    case Comparison.prepare(report) do
      {:ok, data} ->
        scan = %{capture | data: data}
        if current?(request, scan), do: {:ok, scan}, else: failure(:stale_scan)

      {:error, reason} ->
        {:error, Result.inconclusive(reason, capture)}
    end
  end

  defp diagnostic(item, root) do
    file = if item.file, do: Identity.relative(item.file, root)
    site = %{status: item.status, file: file, line: item[:line], column: item[:column]}

    case item do
      %{status: :analysis_limit, rule_id: "SBLW014", reason: reason}
      when reason in [:recursive_call, :nonliteral_default] ->
        Map.merge(site, %{rule_id: "SBLW014", reason: reason})

      %{status: :analysis_limit, limit: kind, value: n} when is_atom(kind) and is_integer(n) ->
        details = Map.merge(site, %{limit: kind, value: n})

        details =
          if is_integer(item[:attempted]),
            do: Map.put(details, :attempted, item.attempted),
            else: details

        if item[:rule_id] == "SBLW014" and
             item[:reason] in [:depth_limit, :clause_limit, :evaluation_limit, :alternative_limit] do
          Map.merge(details, %{rule_id: "SBLW014", reason: item.reason})
        else
          details
        end

      _ ->
        site
    end
  end

  @doc "Recheck the build, review date, baseline and observed inputs at handoff."
  @spec current?(Sobelow.Request.t(), t()) :: boolean()
  def current?(request, scan) do
    scan.build == build(scan.modules) and scan.day == (request.as_of || Date.utc_today()) and
      baseline?(request.baseline, scan.data.scope.inputs.baseline_sha256) and
      Inputs.current?(request.root, scan.manifest)
  end

  defp baseline?(nil, nil), do: true

  defp baseline?(path, expected) do
    case Sobelow.IO.read_file(path) do
      {:ok, bytes} -> Base.encode16(:crypto.hash(:sha256, bytes), case: :lower) == expected
      _ -> false
    end
  end

  defp build(modules) do
    {Incremental.implementation(), Enum.map(modules, &{&1, &1.module_info(:md5)})}
  end

  defp failure(reason), do: {:error, Result.inconclusive(reason)}
end
