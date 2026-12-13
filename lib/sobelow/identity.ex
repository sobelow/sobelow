defmodule Sobelow.Identity do
  @moduledoc false

  alias Sobelow.Utils

  # Exact duplicates cannot be distinguished reliably across edits. Include
  # both count and ordinal so adding or removing a copy requires re-review.
  def assign(findings, root) do
    findings
    |> Enum.group_by(&key(&1, root))
    |> Enum.flat_map(fn {key, group} ->
      count = length(group)

      group
      |> Enum.sort_by(&{&1.vuln_line_no, &1.vuln_col_no})
      |> Enum.with_index(1)
      |> Enum.map(fn {finding, index} ->
        id = "v2:" <> digest({key, count, index})
        %{finding | semantic_id: id, path: relative(finding.filename, root)}
      end)
    end)
  end

  def relative(path, root) do
    if Path.type(path) == :absolute do
      Path.relative_to(path, Path.expand(root))
    else
      String.replace_prefix(path, Utils.normalize_path(root) <> "/", "")
    end
  end

  defp key(finding, root) do
    attributes =
      case finding.attributes do
        %{template: path} = attrs -> %{attrs | template: relative(path, root)}
        attrs -> attrs
      end

    # No line, column, confidence, display text or trace. In particular,
    # Config.Secrets retains only the key and the redacted source marker.
    {finding.rule.id(), relative(finding.filename, root), finding.scope, strip(finding.fun_name),
     finding.call, finding.argument, strip(finding.vuln_source), strip(finding.vuln_variable),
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
