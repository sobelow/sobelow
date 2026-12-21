defmodule Sobelow.Identity do
  @moduledoc false

  alias Sobelow.Utils

  @scope [:arity, :module, :name, :visibility]
  @call [:arity, :module, :name, :kind]

  # Exact duplicates cannot be distinguished reliably across edits. Include
  # both count and ordinal so adding or removing a copy requires re-review.
  @doc "Assign relative paths and versioned semantic IDs, numbering exact duplicates together."
  @spec assign([Sobelow.Finding.t()], Path.t()) :: [Sobelow.Finding.t()]
  def assign(findings, root) do
    root = prefixes(root)

    findings
    |> Enum.map(&%{&1 | path: relative(&1.filename, root)})
    |> Enum.group_by(&key(&1, root))
    |> number(fn finding, id -> %{finding | semantic_id: id} end)
  end

  # Earlier inline event paths skipped the call and argument descriptors.
  # Reconstruct those review keys without making new IDs depend on a trace.
  @doc "Pair earlier inline event review IDs with their current semantic IDs."
  @spec legacy_event_ids([Sobelow.Finding.t()], Path.t()) :: [{String.t(), String.t()}]
  def legacy_event_ids(findings, root) do
    root = prefixes(root)

    findings
    |> Enum.filter(&(&1.rule == Sobelow.XSS.Raw and &1.argument == 0 and not is_nil(&1.call)))
    |> Enum.group_by(&key(%{&1 | argument: nil, call: nil}, root))
    |> number(fn finding, id -> {id, finding.semantic_id} end)
  end

  defp number(groups, build) do
    Enum.flat_map(groups, fn {key, group} ->
      count = length(group)

      group
      |> Enum.sort_by(&{&1.vuln_line_no, &1.vuln_col_no})
      |> Enum.with_index(1)
      |> Enum.map(fn {finding, index} ->
        id = "v2:" <> digest([key, value(count), value(index)])
        build.(finding, id)
      end)
    end)
  end

  # Legacy findings can contain either a display path or an absolute path
  # with its leading slash removed. Normalize both only for the v2 view.
  @doc "Prepare absolute and display path prefixes for a scan root."
  @spec prefixes(Path.t()) :: {Path.t(), Path.t(), Path.t()}
  def prefixes(root) do
    absolute = Path.expand(root)
    {absolute, Utils.normalize_path(absolute) <> "/", Utils.normalize_path(root) <> "/"}
  end

  @doc "Convert a finding path to its review path relative to the scan root."
  @spec relative(Path.t(), Path.t() | {Path.t(), Path.t(), Path.t()}) :: Path.t()
  def relative(path, root) when is_binary(root), do: relative(path, prefixes(root))

  def relative(path, {absolute, expanded, display}) do
    cond do
      Path.type(path) == :absolute -> Path.relative_to(path, absolute)
      String.starts_with?(path, expanded) -> String.replace_prefix(path, expanded, "")
      true -> String.replace_prefix(path, display, "")
    end
  end

  # A finding can keep its identity while its caller changes. Compare the
  # reviewed evidence separately, without recording raw traces in a baseline.
  @doc "Return confidence, basis and an optional path digest for a baseline review."
  @spec review_context(Sobelow.Finding.t(), Path.t() | {Path.t(), Path.t(), Path.t()}) :: map()
  def review_context(finding, root) do
    {context, _} = review_evidence(finding, root)
    context
  end

  @doc false
  @spec review_evidence(Sobelow.Finding.t(), Path.t() | {Path.t(), Path.t(), Path.t()}) ::
          {map(), [[{Path.t(), String.t()}]]}
  def review_evidence(finding, root) do
    paths =
      for steps <- finding.code_flows do
        for {file, _line, _column, message} <- steps, do: {relative(file, root), message}
      end

    context = %{
      "confidence" => Atom.to_string(finding.confidence),
      "basis" => Atom.to_string(finding.evidence),
      "path_digest" =>
        if(paths != [], do: digest(:erlang.term_to_binary(paths, minor_version: 1)))
    }

    {context, paths}
  end

  defp key(finding, root) do
    attributes =
      case finding.attributes do
        %{template: path} = attrs -> %{attrs | template: relative(path, root)}
        attrs -> attrs
      end

    # No line, column, confidence, display text or trace. In particular,
    # Config.Secrets retains only the key and the redacted source marker.
    fields = [
      value(Sobelow.Finding.rule_id(finding)),
      value(finding.path),
      signature(finding.scope, @scope),
      value(strip(finding.fun_name)),
      signature(finding.call, @call),
      value(finding.argument),
      value(strip(finding.vuln_source)),
      value(strip(finding.identity_variable || finding.vuln_variable)),
      value(Enum.sort(for {k, v} <- attributes, do: {k, strip(v)}))
    ]

    # Preserve the v2 external term format {{fields...}, count, index}.
    # Both tuples use SMALL_TUPLE_EXT. Count and index follow after grouping.
    [<<131, 104, 3, 104, length(fields)>>, fields]
  end

  # OTP 25 and 26+ enumerate these atom keys differently. Even :deterministic
  # puts :kind before :module, invalidating existing reviews. Emit MAP_EXT
  # in the reference order and omit any new display fields from identity.
  defp signature(nil, _), do: value(nil)

  defp signature(signature, fields) do
    pairs =
      for name <- fields,
          {:ok, item} <- [Map.fetch(signature, name)],
          do: [value(name), value(item)]

    [<<116, length(pairs)::32>>, pairs]
  end

  defp value(term) do
    <<131, bytes::binary>> = :erlang.term_to_binary(term, minor_version: 1)
    bytes
  end

  defp strip(term) do
    Macro.prewalk(term, fn
      {form, meta, args} when is_list(meta) -> {form, [], args}
      node -> node
    end)
  end

  defp digest(bytes) do
    :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)
  end
end
