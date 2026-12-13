defmodule Sobelow.Identity do
  @moduledoc false

  alias Sobelow.Utils

  # Exact duplicates cannot be distinguished reliably across edits. Include
  # both count and ordinal so adding or removing a copy requires re-review.
  def assign(findings, root) do
    root = prefixes(root)

    findings
    |> Enum.map(&%{&1 | path: relative(&1.filename, root)})
    |> Enum.group_by(&key(&1, root))
    |> Enum.flat_map(fn {key, group} ->
      count = length(group)

      group
      |> Enum.sort_by(&{&1.vuln_line_no, &1.vuln_col_no})
      |> Enum.with_index(1)
      |> Enum.map(fn {finding, index} ->
        id = "v2:" <> digest({key, count, index})
        %{finding | semantic_id: id}
      end)
    end)
  end

  # Legacy findings can contain either a display path or an absolute path
  # with its leading slash removed. Normalize both only for the v2 view.
  defp prefixes(root) do
    absolute = Path.expand(root)
    {absolute, Utils.normalize_path(absolute) <> "/", Utils.normalize_path(root) <> "/"}
  end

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
  def review_context(finding, root) do
    paths =
      for steps <- finding.code_flows do
        for {file, _line, _column, message} <- steps, do: {relative(file, root), message}
      end

    %{
      "confidence" => Atom.to_string(finding.confidence),
      "basis" => Atom.to_string(finding.evidence),
      "path_digest" => if(paths != [], do: digest(paths))
    }
  end

  defp key(finding, root) do
    attributes =
      case finding.attributes do
        %{template: path} = attrs -> %{attrs | template: relative(path, root)}
        attrs -> attrs
      end

    # No line, column, confidence, display text or trace. In particular,
    # Config.Secrets retains only the key and the redacted source marker.
    {finding.rule.id(), finding.path, finding.scope, strip(finding.fun_name), finding.call,
     finding.argument, strip(finding.vuln_source), strip(finding.vuln_variable),
     Enum.sort(for {k, v} <- attributes, do: {k, strip(v)})}
  end

  defp strip(term) do
    Macro.prewalk(term, fn
      {form, meta, args} when is_list(meta) -> {form, [], args}
      node -> node
    end)
  end

  defp digest(term) do
    :crypto.hash(:sha256, :erlang.term_to_binary(term, minor_version: 1))
    |> Base.encode16(case: :lower)
  end
end
