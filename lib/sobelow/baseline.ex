defmodule Sobelow.Baseline do
  @moduledoc """
  Reviewable version 2 suppressions. The library reads one only when a
  request specifies `:baseline`. `export/2` returns JSON and never writes
  files. Entries identify individual findings, including the checked argument.
  """

  alias Sobelow.{Identity, ScanError}

  @empty %{matched: [], changed: [], expired: [], stale: [], unexamined: []}

  @doc """
  Export all unsuppressed findings from a complete report, including findings
  below the display threshold. Supply a nonempty `:owner` and `:reason`.
  Optional `:expires` is the first inactive UTC date in ISO 8601 format.
  Invalid reviews and incomplete scans return a `Sobelow.ScanError`.
  JSON encoding errors are returned unchanged.
  """
  @spec export(Sobelow.Report.t(), keyword()) ::
          {:ok, String.t()}
          | {:error, Exception.t()}
  def export(%{status: :complete} = report, options) do
    review = %{
      "owner" => options[:owner],
      "reason" => options[:reason],
      "expires" => options[:expires]
    }

    if review?(review) do
      entries =
        Enum.map(report.findings, fn finding ->
          Map.merge(review, %{
            "id" => finding.semantic_id,
            "evidence" => Identity.review_context(finding, report.root),
            "file" => finding.path,
            "rule_id" => Sobelow.Finding.rule_id(finding)
          })
        end)

      Jason.encode(%{version: 2, entries: entries}, pretty: true)
    else
      {:error,
       %ScanError{message: "Expected a baseline owner, reason and optional YYYY-MM-DD expiry"}}
    end
  end

  def export(_, _), do: {:error, %ScanError{message: "A baseline requires a complete scan"}}

  @doc false
  @spec read!(Sobelow.Request.t()) :: [map()]
  def read!(request), do: elem(read_with_digest!(request), 0)

  # Hash the exact bytes we evaluated. Two files can have identical review
  # IDs and notes but accept different evidence for the same helper.
  @doc false
  @spec read_with_digest!(Sobelow.Request.t()) :: {[map()], String.t() | nil}
  def read_with_digest!(%{baseline: nil}), do: {[], nil}

  def read_with_digest!(request) do
    path = Path.expand(request.baseline, request.root)

    with {:ok, bytes} <- Sobelow.IO.read_file(path),
         {:ok, %{"version" => 2, "entries" => entries}} when is_list(entries) <-
           Jason.decode(bytes),
         true <- Enum.all?(entries, &entry?/1),
         true <- Enum.uniq_by(entries, & &1["id"]) == entries do
      {entries, :crypto.hash(:sha256, bytes) |> Base.encode16(case: :lower)}
    else
      _ -> raise ScanError, "Cannot read a valid version 2 baseline from #{path}"
    end
  end

  defp entry?(%{"id" => id, "file" => file, "rule_id" => rule} = entry) do
    text?(id) and Regex.match?(~r/\Av2:[a-f0-9]{64}\z/, id) and
      text?(file) and text?(rule) and review?(entry)
  end

  defp entry?(_), do: false

  defp review?(entry) do
    text?(entry["owner"]) and text?(entry["reason"]) and valid_date?(entry["expires"])
  end

  defp text?(value), do: is_binary(value) and String.trim(value) != ""
  defp valid_date?(nil), do: true
  defp valid_date?(date), do: is_binary(date) and match?({:ok, _}, Date.from_iso8601(date))

  @doc false
  @spec match(
          [map()],
          [Sobelow.Finding.t()],
          Sobelow.Request.t(),
          [String.t()],
          Sobelow.Report.status()
        ) :: {%{optional(String.t()) => map()}, map()}
  def match([], _, _, _, _), do: {%{}, @empty}

  def match(entries, findings, request, rules, status) do
    by_id = Map.new(findings, &{&1.semantic_id, &1})
    aliases = event_aliases(entries, by_id, request.root)
    checked = MapSet.new(rules)
    today = request.as_of || Date.utc_today()

    results =
      for entry <- entries do
        id = entry["id"]
        finding = Map.get(by_id, Map.get(aliases, id, id))

        state =
          cond do
            expired?(entry["expires"], today) ->
              :expired

            finding && finding.path == entry["file"] &&
                Sobelow.Finding.rule_id(finding) == entry["rule_id"] ->
              review_state(entry, finding, request.root)

            status != :complete or not MapSet.member?(checked, entry["rule_id"]) ->
              :unexamined

            excluded?(entry["file"], request) ->
              :unexamined

            true ->
              :stale
          end

        {state, id, entry}
      end

    matches =
      for {:matched, id, entry} <- results,
          into: %{},
          do: {Map.get(aliases, id, id), Map.take(entry, ~w(owner reason expires))}

    groups = Enum.group_by(results, &elem(&1, 0), &elem(&1, 1))
    groups = if map_size(aliases) == 0, do: groups, else: Map.put(groups, :aliases, aliases)
    {matches, Map.merge(@empty, groups)}
  end

  defp event_aliases(entries, current, root) do
    missing =
      for %{"id" => id, "evidence" => %{"basis" => "event_path"}} <- entries,
          not Map.has_key?(current, id),
          into: MapSet.new(),
          do: id

    if MapSet.size(missing) == 0 do
      %{}
    else
      # A current review always takes precedence over a historical alias.
      reviewed = MapSet.new(entries, & &1["id"])

      for {id, current_id} <- Identity.legacy_event_ids(Map.values(current), root),
          MapSet.member?(missing, id),
          not MapSet.member?(reviewed, current_id),
          into: %{},
          do: {id, current_id}
    end
  end

  defp review_state(entry, finding, root) do
    if entry["evidence"] == Identity.review_context(finding, root), do: :matched, else: :changed
  end

  defp expired?(nil, _), do: false
  defp expired?(date, today), do: Date.compare(Date.from_iso8601!(date), today) != :gt

  defp excluded?(file, request) do
    path = Path.expand(file, request.root)

    local = if request.workspace, do: Regex.replace(~r/\Aapps\/[^\/]+\//, file, ""), else: file

    script? =
      String.starts_with?(local, ["scripts/", "priv/"]) or
        (String.starts_with?(local, ["web/", "lib/"]) and Path.extname(local) == ".exs")

    (not request.include_scripts and script?) or
      (not request.include_mix_tasks and String.contains?(file, "/mix/tasks/")) or
      Enum.any?(request.ignore_files, &(Path.expand(&1, request.root) == path))
  end
end
