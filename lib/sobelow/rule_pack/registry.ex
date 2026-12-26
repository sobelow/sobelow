defmodule Sobelow.RulePack.Registry do
  @moduledoc false

  alias Sobelow.{Registry, ScanError}

  @type rule :: %{
          module: module(),
          namespace: String.t(),
          name: String.t(),
          id: String.t(),
          description: String.t(),
          help: String.t(),
          inputs: [Sobelow.Rule.Input.kind()]
        }

  @version Mix.Project.config()[:version]
  @namespace ~r/\A[A-Z][A-Za-z0-9]*\z/
  @slug ~r/\A[a-z0-9]+(?:-[a-z0-9]+)*\z/
  @kinds [:function, :template, :pipeline]

  @doc "Validate precompiled rule packs and reject duplicate or reserved names and identifiers."
  @spec register!([module()]) :: [rule()]
  def register!([]), do: []

  def register!(packs) do
    unless nonempty_list?(packs), do: raise(ScanError, "Invalid rule pack list")

    manifests = Enum.map(packs, &manifest!/1)
    unique!(Enum.map(manifests, & &1.namespace), "rule pack namespace")

    rules =
      for %{namespace: namespace, rules: modules} <- manifests, module <- modules do
        rule!(module, namespace)
      end

    unique!(Enum.map(rules, & &1.module), "rule module")
    unique!(Enum.map(rules, & &1.name), "rule name")
    unique!(Enum.map(rules, & &1.id), "rule ID")
    rules
  end

  @doc "Check for a registered rule name or pack namespace."
  @spec known?([rule()], String.t()) :: boolean()
  def known?(rules, name), do: Enum.any?(rules, &matches?(&1, name))

  @doc "Select rules by name or namespace, applying exclusions last."
  @spec select([rule()], [String.t()], [String.t()]) :: [rule()]
  def select(rules, only, ignore) do
    Enum.filter(rules, fn rule ->
      (only == [] or Enum.any?(only, &matches?(rule, &1))) and
        not Enum.any?(ignore, &matches?(rule, &1))
    end)
  end

  defp matches?(rule, name), do: name in [rule.name, rule.namespace]

  @doc "Build a SARIF rule descriptor from the registered metadata and help text."
  @spec descriptor(rule()) :: map()
  def descriptor(rule) do
    %{
      id: rule.id,
      name: rule.name,
      shortDescription: %{text: rule.description},
      fullDescription: %{text: rule.description},
      help: %{text: rule.help, markdown: rule.help}
    }
  end

  defp manifest!(module) do
    with %{namespace: namespace, sobelow: constraint, rules: rules} <- read!(module, :manifest),
         true <- is_binary(namespace) and is_binary(constraint) and nonempty_list?(rules) do
      if not Regex.match?(@namespace, namespace) or not is_nil(Registry.lookup(namespace)),
        do: raise(ScanError, "Invalid or reserved rule pack namespace #{inspect(namespace)}")

      compatible!(module, constraint)
      %{namespace: namespace, rules: rules}
    else
      _ -> raise ScanError, "Invalid rule pack manifest from #{inspect(module)}"
    end
  end

  defp compatible!(module, constraint) do
    with {:ok, requirement} <- Version.parse_requirement(constraint),
         true <- Version.match?(@version, requirement) do
      :ok
    else
      _ -> raise ScanError, "Rule pack #{inspect(module)} requires a compatible Sobelow version"
    end
  end

  defp rule!(module, namespace) do
    case read!(module, :definition) do
      %{id: id, name: name, description: description, inputs: inputs} = definition ->
        help = Map.get(definition, :help, description)

        unless namespaced?(name, namespace, ".", @namespace) and is_nil(Registry.lookup(name)) and
                 namespaced?(id, namespace, "/", @slug) and text?(description) and text?(help) and
                 nonempty_list?(inputs) and inputs == Enum.uniq(inputs) and inputs -- @kinds == [] and
                 function_exported?(module, :check, 1) do
          raise ScanError, "Invalid rule definition from #{inspect(module)}"
        end

        %{
          module: module,
          namespace: namespace,
          name: name,
          id: id,
          description: description,
          help: help,
          inputs: inputs
        }

      _ ->
        raise ScanError, "Invalid rule definition from #{inspect(module)}"
    end
  end

  defp nonempty_list?([_ | _] = values), do: not List.improper?(values)
  defp nonempty_list?(_), do: false

  defp namespaced?(name, namespace, separator, pattern) when is_binary(name) do
    case String.split(name, separator, parts: 2) do
      [^namespace, suffix] -> Regex.match?(pattern, suffix)
      _ -> false
    end
  end

  defp namespaced?(_, _, _, _), do: false

  defp text?(text), do: is_binary(text) and String.valid?(text) and String.trim(text) != ""

  defp unique!(entries, label) do
    unless length(entries) == MapSet.size(MapSet.new(entries)),
      do: raise(ScanError, "Duplicate #{label}")
  end

  defp read!(module, callback) do
    if is_atom(module) and Code.ensure_loaded?(module) and function_exported?(module, callback, 0) do
      invoke!(module, callback)
    else
      raise ScanError, "Expected a precompiled module implementing #{callback}/0"
    end
  end

  defp invoke!(module, callback) do
    apply(module, callback, [])
  catch
    _, _ -> raise ScanError, "Could not read #{callback}/0 from #{inspect(module)}"
  end
end
