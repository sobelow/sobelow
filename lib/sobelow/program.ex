defmodule Sobelow.Program do
  @moduledoc false

  alias Sobelow.{Config, Registry, Scan}
  alias Sobelow.Scan.Discovery

  defstruct [
    :root,
    :app_name,
    :files,
    :templates,
    :routers,
    :rules,
    :functions,
    :settings,
    :dependencies
  ]

  def prepare(request, kind, selected) do
    Scan.configure_request(request)
    root = request.root <> "/"
    project = discover(root, kind)
    Scan.bind_project(project)

    allowed = selected.rules -- project.ignored_checks

    rules =
      if kind == :shared,
        do: Enum.filter(allowed, &(Registry.input(&1) in [:config, :tls, :dependency])),
        else: allowed

    settings =
      if Config in selected.categories do
        rules
        |> Enum.filter(&(Registry.category(&1) == Config))
        |> Config.inputs(root, project.routers, project.endpoints, project.files)
      else
        []
      end

    %__MODULE__{
      root: root,
      app_name: project.app_name,
      files: project.files,
      templates: project.templates,
      routers: project.routers,
      rules: rules,
      functions: Enum.filter(rules, &(Registry.input(&1) in [:function, :render])),
      settings: settings,
      dependencies: Registry.with_input(rules, :dependency)
    }
  end

  def function_arguments(check, fun, meta, root) do
    case Registry.input(check) do
      :function ->
        [fun, meta]

      :render ->
        controller =
          if meta.controller?,
            do: meta.filename |> String.replace_suffix("_controller.ex", "") |> Path.basename()

        [fun, meta, root, controller]
    end
  end

  defp discover(_, :shared) do
    %{
      app_name: nil,
      ignored_checks: [],
      files: [],
      templates: %{},
      routers: [],
      endpoints: []
    }
  end

  defp discover(root, {:child, shared}) do
    root |> discover(:single) |> Map.put(:shared_root, shared)
  end

  defp discover(root, :single), do: Discovery.prepare(root)
end
