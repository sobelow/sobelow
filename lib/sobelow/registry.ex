defmodule Sobelow.Registry do
  @moduledoc false

  # One ordered inventory drives CLI help, lookup, selection, SARIF and the
  # execution plan. Never construct a module atom from project or CLI text.
  @groups [
    {Sobelow.XSS,
     [
       {Sobelow.XSS.SendResp, {:function, 2}},
       {Sobelow.XSS.ContentType, {:function, 1}},
       {Sobelow.XSS.Raw, {:render, 0}},
       {Sobelow.XSS.HTML, {:function, 1}}
     ]},
    {Sobelow.SQL,
     [
       {Sobelow.SQL.Query, :function},
       {Sobelow.SQL.Stream, {:function, 1}}
     ]},
    {Sobelow.Traversal,
     [
       {Sobelow.Traversal.SendFile, {:function, 2}},
       {Sobelow.Traversal.FileModule, :function},
       {Sobelow.Traversal.SendDownload, {:function, 1}}
     ]},
    {Sobelow.RCE,
     [
       {Sobelow.RCE.EEx, {:function, 0}},
       {Sobelow.RCE.CodeModule, {:function, 0}},
       {Sobelow.RCE.File, :function},
       {Sobelow.RCE.Compile, :function}
     ]},
    {Sobelow.Misc,
     [
       {Sobelow.Misc.BinToTerm, {:function, 0, :project}}
     ]},
    {Sobelow.Config,
     [
       {Sobelow.Config.CSRF, :router},
       {Sobelow.Config.CSRFRoute, :router},
       {Sobelow.Config.Headers, :router},
       {Sobelow.Config.CSP, :router},
       {Sobelow.Config.Secrets, :config},
       {Sobelow.Config.HTTPS, :config},
       {Sobelow.Config.HSTS, :config},
       {Sobelow.Config.CSWH, :endpoint},
       {Sobelow.Config.TLSVerify, :tls},
       {Sobelow.Config.WeakTLS, :tls}
     ]},
    {Sobelow.CI,
     [
       {Sobelow.CI.System, {:function, 0}},
       {Sobelow.CI.OS, {:function, 0}}
     ]},
    {Sobelow.DOS,
     [
       {Sobelow.DOS.StringToAtom, {:function, 0}},
       {Sobelow.DOS.ListToAtom, {:function, 0}},
       {Sobelow.DOS.BinToAtom, {:function, 0}},
       {Sobelow.DOS.DecodeAtoms, {:function, 0}},
       {Sobelow.DOS.Consult, :function},
       {Sobelow.DOS.ModuleConcat, :function},
       {Sobelow.DOS.Zip, :function},
       {Sobelow.DOS.Decompression, :function},
       {Sobelow.DOS.Tar, :function},
       {Sobelow.DOS.XML, :function},
       {Sobelow.DOS.CompressedFile, :function},
       {Sobelow.DOS.Regex, :function}
     ]},
    {Sobelow.Crypto,
     [
       {Sobelow.Crypto.WeakHash, :function},
       {Sobelow.Crypto.WeakCipher, :function},
       {Sobelow.Crypto.WeakSignature, :function}
     ]},
    {Sobelow.Vuln,
     [
       {Sobelow.Vuln.PlugNull, :dependency},
       {Sobelow.Vuln.CookieRCE, :dependency},
       {Sobelow.Vuln.HeaderInject, :dependency},
       {Sobelow.Vuln.Redirect, :dependency},
       {Sobelow.Vuln.Coherence, :dependency},
       {Sobelow.Vuln.Ecto, :dependency}
     ]}
  ]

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
          |> Map.put("Vuln.Plug", Sobelow.Vuln.CookieRCE)
  @lookup Map.put(@active, "Misc.FilePath", Sobelow.Misc.FilePath)

  def categories, do: @categories
  def names, do: @names
  def lookup(name), do: Map.get(@lookup, name)

  # ID lookup is for documentation. Keep names and aliases for selection
  # and inline skips unchanged, and never convert a caller's text to an atom.
  def details("SBLW" <> _ = id) do
    Enum.find(Map.keys(@parents), &(&1.id() == id))
  end

  def details(name), do: lookup(name)
  def active?(name), do: Map.has_key?(@active, name)
  def category(module), do: Map.fetch!(@parents, module)

  def input(module) do
    case Map.fetch!(@inputs, module) do
      {input, _, :project} -> input
      {input, _} -> input
      input -> input
    end
  end

  # SQL and two-path file calls set their own argument on the finding.
  def argument(module) do
    case Map.fetch!(@inputs, module) do
      {_, index, :project} -> index
      {_, index} -> index
      _ -> nil
    end
  end

  def checks(category), do: Enum.map(Keyword.fetch!(@groups, category), &elem(&1, 0))

  # A project phase supplements the ordinary per-definition check.
  def with_input(checks, :project),
    do: Enum.filter(checks, &match?({_, _, :project}, Map.fetch!(@inputs, &1)))

  def with_input(checks, input), do: Enum.filter(checks, &(input(&1) == input))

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
