defmodule Sobelow.Program do
  @moduledoc false

  alias Sobelow.{Config, Registry, Scan, Vuln}
  alias Sobelow.Scan.Discovery

  defstruct [:root, :files, :templates, :rules, :functions, :settings, :dependencies]

  def prepare(request) do
    Scan.configure_request(request)
    root = request.root <> "/"
    project = Discovery.prepare(root, Registry.categories())
    Scan.configure_request(request, project)
    Scan.index_templates(project.templates)
    rules = Enum.flat_map(project.allowed, &Sobelow.allowed_checks(&1, Registry.checks(&1)))

    settings =
      if Config in project.allowed do
        rules
        |> Enum.filter(&(&1 in Registry.checks(Config)))
        |> Config.inputs(root, project.routers, project.endpoints, project.files)
      else
        []
      end

    %__MODULE__{
      root: root,
      files: project.files,
      templates: project.templates,
      rules: rules,
      functions: Enum.filter(rules, &(Registry.input(&1) in [:function, :render])),
      settings: settings,
      dependencies: Enum.filter(rules, &(&1 in Registry.checks(Vuln)))
    }
  end
end
