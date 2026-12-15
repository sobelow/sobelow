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

  def scan(request) do
    day = request.as_of || Date.utc_today()

    with {:ok, %{type: :directory}} <- File.lstat(request.root),
         {:ok, {:ok, report}, manifest} <-
           Inputs.capture(request.root, &Engine.scan(%{request | as_of: day}, &1)) do
      prepare(request, report, manifest, day)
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
    %{status: item.status, file: file, line: item[:line], column: item[:column]}
  end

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
