defmodule Sobelow.Registry do
  @moduledoc false

  # One ordered inventory drives CLI help, lookup, selection, SARIF and the
  # execution plan. Categories read the registry at compile time, so keep
  # their names as data here, independent of the check implementations.
  # Only these fixed names may become modules, never project or CLI text.
  @inventory [
    {:XSS,
     [
       {:SendResp, {:function, 2}},
       {:ContentType, {:function, 1}},
       {:Raw, {:render, 0}},
       {:HTML, {:function, 1}}
     ]},
    {:SQL,
     [
       {:Query, :function},
       {:Stream, {:function, 1}}
     ]},
    {:Traversal,
     [
       {:SendFile, {:function, 2}},
       {:FileModule, :function},
       {:SendDownload, {:function, 1}}
     ]},
    {:RCE,
     [
       {:EEx, {:function, 0}},
       {:CodeModule, {:function, 0}},
       {:File, :function},
       {:Compile, :function}
     ]},
    {:Misc,
     [
       {:BinToTerm, {:function, 0, :project}}
     ]},
    {:Config,
     [
       {:CSRF, :router},
       {:CSRFRoute, :router},
       {:Headers, :router},
       {:CSP, :router},
       {:Secrets, :config},
       {:HTTPS, :config},
       {:HSTS, :config},
       {:CSWH, :endpoint},
       {:TLSVerify, :tls},
       {:WeakTLS, :tls}
     ]},
    {:CI,
     [
       {:System, {:function, 0}},
       {:OS, {:function, 0}}
     ]},
    {:DOS,
     [
       {:StringToAtom, {:function, 0}},
       {:ListToAtom, {:function, 0}},
       {:BinToAtom, {:function, 0}},
       {:DecodeAtoms, {:function, 0}},
       {:Consult, :function},
       {:ModuleConcat, :function},
       {:Zip, :function},
       {:Decompression, :function},
       {:Tar, :function},
       {:XML, :function},
       {:CompressedFile, :function},
       {:Regex, :function}
     ]},
    {:Crypto,
     [
       {:WeakHash, :function},
       {:WeakCipher, :function},
       {:WeakSignature, :function}
     ]},
    {:Vuln,
     [
       {:PlugNull, :dependency},
       {:CookieRCE, :dependency},
       {:HeaderInject, :dependency},
       {:Redirect, :dependency},
       {:Coherence, :dependency},
       {:Ecto, :dependency}
     ]}
  ]

  @groups Enum.map(@inventory, fn {category, checks} ->
            parent = Module.concat("Sobelow", category)
            {parent, Enum.map(checks, fn {name, kind} -> {Module.concat(parent, name), kind} end)}
          end)

  @categories Enum.map(@groups, &elem(&1, 0))
  @parents for {category, pairs} <- @groups, {check, _} <- pairs, into: %{}, do: {check, category}
  @inputs Map.new(Enum.flat_map(@groups, &elem(&1, 1)))
  @modules Enum.flat_map(@groups, fn {category, pairs} ->
             [category | Enum.map(pairs, &elem(&1, 0))]
           end)
  @names Enum.map(@modules, fn module ->
           module |> Module.split() |> tl() |> Enum.join(".")
         end)
  @active Map.new(Enum.zip(@names, @modules))
          |> Map.put("Vuln.Plug", Module.concat("Sobelow", "Vuln.CookieRCE"))
  @lookup Map.put(@active, "Misc.FilePath", Module.concat("Sobelow", "Misc.FilePath"))

  @type input :: :function | :render | :router | :endpoint | :config | :tls | :dependency

  @doc "List categories in their CLI and execution order."
  @spec categories() :: [module()]
  def categories, do: @categories

  @doc "List canonical category and rule names, excluding compatibility aliases."
  @spec names() :: [String.t()]
  def names, do: @names

  @doc "Resolve a canonical name or a historical alias without creating atoms from input."
  @spec lookup(String.t()) :: module() | nil
  def lookup(name), do: Map.get(@lookup, name)

  # ID lookup is for documentation. Keep names and aliases for selection
  # and inline skips unchanged, and never convert a caller's text to an atom.
  @doc "Resolve a help request by SARIF ID, rule name or category."
  @spec details(String.t()) :: module() | nil
  def details("SBLW" <> _ = id) do
    Enum.find(Map.keys(@parents), &(&1.id() == id))
  end

  def details(name), do: lookup(name)

  @doc "Check whether a name can participate in rule selection."
  @spec active?(String.t()) :: boolean()
  def active?(name), do: Map.has_key?(@active, name)

  @doc "Fetch the parent category of a registered check."
  @spec category(module()) :: module()
  def category(module), do: Map.fetch!(@parents, module)

  @doc "Return the input shape expected by a registered check."
  @spec input(module()) :: input()
  def input(module) do
    case Map.fetch!(@inputs, module) do
      {input, _, :project} -> input
      {input, _} -> input
      input -> input
    end
  end

  # SQL and two-path file calls set their own argument on the finding.
  @doc "Return a fixed zero-based argument index, or nil when the check chooses it per finding."
  @spec argument(module()) :: non_neg_integer() | nil
  def argument(module) do
    case Map.fetch!(@inputs, module) do
      {_, index, :project} -> index
      {_, index} -> index
      _ -> nil
    end
  end

  @doc "List a category's checks in registry order."
  @spec checks(module()) :: [module()]
  def checks(category), do: Enum.map(Keyword.fetch!(@groups, category), &elem(&1, 0))

  # A project phase supplements the ordinary per-definition check.
  @doc "Select checks for a phase, including supplemental project passes."
  @spec with_input([module()], input() | :project) :: [module()]
  def with_input(checks, :project),
    do: Enum.filter(checks, &match?({_, _, :project}, Map.fetch!(@inputs, &1)))

  def with_input(checks, input), do: Enum.filter(checks, &(input(&1) == input))

  @type selection :: %{categories: [module()], rules: [module()]}

  @doc "Select categories and their active rules in registry order, applying explicit ignores."
  @spec selection([String.t()], [String.t()]) :: selection()
  def selection(only, ignore) do
    ignored = ignored(only, ignore)
    categories = @categories -- ignored
    %{categories: categories, rules: Enum.flat_map(categories, &(checks(&1) -- ignored))}
  end

  defp ignored(only, ignore) do
    ignored = Enum.map(ignore, &lookup/1)

    case Enum.map(only, &lookup/1) do
      [] -> ignored
      only -> ignored ++ Enum.flat_map(@categories, &unselected(&1, only))
    end
  end

  # A selected check keeps its category, and a selected category keeps all
  # of its checks. Explicit ignores take precedence in both cases.
  defp unselected(category, only) do
    checks = checks(category)

    cond do
      category in only -> []
      Enum.any?(checks, &(&1 in only)) -> checks -- only
      true -> [category | checks]
    end
  end
end
