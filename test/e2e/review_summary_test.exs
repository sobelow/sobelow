Code.require_file("../../tools/review/review_summary.exs", __DIR__)

defmodule Sobelow.ReviewSummaryTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.{Baseline, Report}
  alias Sobelow.Tools.ReviewSummary

  @moduletag :tmp_dir
  @empty ~s({"version":2,"entries":[]})
  @review [owner: "PRIVATE_OWNER", reason: "PRIVATE_REASON"]
  @controller "lib/page_controller.ex"
  @caller ~s|from_constant("guide.txt")|
  @request ~s|from_constant(params["PRIVATE_FIELD"])|

  defp export(root) do
    {:ok, report} = Sobelow.scan(root: root, router: :none)
    {:ok, baseline} = Baseline.export(report, @review)
    baseline
  end

  @spec reviewed_base(Path.t(), keyword()) :: {String.t(), String.t()}
  defp reviewed_base(root, opts \\ []) do
    File.cp_r!(fixture_path("quality"), root)
    trusted = export(root)
    {trusted, report(root, trusted, opts)}
  end

  defp report(root, baseline, opts \\ []) do
    path = Path.join(root, "trusted.json")
    File.write!(path, baseline)
    defaults = [root: root, baseline: path, router: :none, exit: :high, strict: true]
    {:ok, report} = Sobelow.scan(Keyword.merge(defaults, opts))
    Report.render(report, "json-v2")
  end

  defp edit(root, from, to, path \\ @controller) do
    file = Path.join(root, path)
    source = File.read!(file)
    assert source =~ from
    File.write!(file, String.replace(source, from, to))
  end

  defp unavailable(baseline, base, head) do
    assert {md, 2} = ReviewSummary.compare(baseline, base, head)
    assert md =~ "Comparison unavailable"
    refute md =~ "0 new"
    refute md =~ "### New findings"
    refute md =~ "### Changed evidence"
    refute md =~ "PRIVATE"
    md
  end

  test "only the caller changes, reopening the unchanged helper with an ordered path", %{
    tmp_dir: root
  } do
    {trusted, base} = reviewed_base(root)
    edit(root, @caller, @request)
    head = report(root, trusted)
    assert head =~ "PRIVATE_FIELD"
    assert base =~ "PRIVATE_REASON"

    assert {md, 1} = ReviewSummary.compare(trusted, base, head)
    assert md =~ "0 new findings · 1 evidence change"
    assert md =~ "| Base | 15 | 0 | 0 | 0 | 0 |"
    assert md =~ "| Head | 14 | 1 | 0 | 0 | 0 |"
    assert md =~ "accepted → reopened"

    # Elixir 1.12 locates File.read at the dot, later parsers at the name.
    assert [%{"location" => %{"line" => 45, "column" => column}}] =
             Jason.decode!(head)["findings"]

    assert column in [38, 39]
    assert md =~ "`SBLW019` at `lib/page_controller.ex:45:#{column}` · argument 0"
    assert md =~ "low (`literal_argument`) → high (`request_path`) · path added"

    assert md =~
             "Head path · `lib/page_controller.ex:7:7` → `lib/page_controller.ex:13:5` → " <>
               "`lib/page_controller.ex:45:22` → `lib/page_controller.ex:45:#{column}`"

    refute String.contains?(md, ["PRIVATE", "File.read", "params", "from_constant", root])
    assert {^md, 1} = ReviewSummary.compare(trusted, base, head)

    # Same IDs, files, owners and reasons. A baseline taken from the modified
    # checkout accepts a different path and hides the very change under review.
    other = export(root)
    other_head = report(root, other)
    assert Jason.decode!(other_head)["findings"] == []
    assert unavailable(trusted, base, other_head) =~ "trusted baseline"
    assert unavailable(other, base, other_head) =~ "trusted baseline"
    assert unavailable(trusted <> "\n", base, head) =~ "trusted baseline"
  end

  test "evidence can change again after a review already reopened on the base", %{tmp_dir: root} do
    File.cp_r!(fixture_path("quality"), root)
    trusted = File.read!("test/fixtures/compatibility/65303a5_reviews.json")
    base = report(root, trusted)
    assert {md, 1} = ReviewSummary.compare(trusted, base, base)
    assert md =~ "0 new findings · 0 evidence changes"
    assert md =~ "| Head | 8 | 7 | 0 | 0 | 0 |"

    edit(root, @caller, @request)
    first = report(root, trusted)
    edit(root, "PRIVATE_FIELD", "PRIVATE_OTHER")
    second = report(root, trusted)
    assert {md, 1} = ReviewSummary.compare(trusted, first, second)
    assert md =~ "0 new findings · 1 evidence change"
    assert md =~ "high (`request_path`) → high (`request_path`) · path changed"
    assert md =~ "Base path"
    assert md =~ "Head path"
    refute md =~ "PRIVATE"
    assert {md, 1} = ReviewSummary.compare(trusted, first, base)
    assert md =~ "path lost"
    assert md =~ "reopened → accepted"
  end

  test "a new ID, changed unreviewed evidence and existing unreviewed findings stay separate",
       %{tmp_dir: root} do
    File.cp_r!(fixture_path("quality"), root)
    base = report(root, @empty)
    edit(root, @caller, @request)
    edit(root, "File.read(\"guide.txt\")", "File.read(params[\"PRIVATE_NEW\"])")
    head = report(root, @empty)
    assert {md, 1} = ReviewSummary.compare(@empty, base, head)
    assert md =~ "1 new finding · 1 evidence change"
    assert md =~ "14 unchanged (14 never reviewed)"
    assert md =~ "### Changed evidence"
    assert md =~ "### New findings"
    assert md =~ "low (`literal_argument`) → high (`request_path`)"
    assert length(Regex.scan(~r/· unreviewed/, md)) == 2
    refute md =~ "PRIVATE"
  end

  test "relocation and line shifts preserve unreviewed IDs and paths despite changed fingerprints",
       %{tmp_dir: dir} do
    root = Path.join(dir, "base")
    copy = Path.join(dir, "head")
    File.cp_r!(fixture_path("quality"), root)
    File.cp_r!(root, copy)
    base = report(root, @empty)
    edit(copy, "defmodule Quality.PageController", "\n\n\ndefmodule Quality.PageController")
    moved = report(copy, @empty)
    before = Enum.find(Jason.decode!(base)["findings"], &(&1["location"]["file"] == @controller))
    shifted = Enum.find(Jason.decode!(moved)["findings"], &(&1["id"] == before["id"]))
    assert shifted["location"]["line"] == before["location"]["line"] + 3

    for hash <- ~w(phash2 md5) do
      refute Map.fetch!(shifted["fingerprints"], hash) == Map.fetch!(before["fingerprints"], hash)
    end

    assert {md, 1} = ReviewSummary.compare(@empty, base, moved)
    assert md =~ "0 new findings · 0 evidence changes"
    assert md =~ "15 unchanged (15 never reviewed)"
    refute md =~ "###"

    File.write!(Path.join(copy, "lib/copy.ex"), """
    defmodule Documents do
      def copy(path), do: File.cp(path, path)
    end
    """)

    head = report(copy, @empty)
    assert {md, 1} = ReviewSummary.compare(@empty, base, head)
    assert md =~ "2 new findings · 0 evidence changes"
    assert md =~ "15 unchanged (15 never reviewed)"
    assert md =~ "argument 0"
    assert md =~ "argument 1"
    assert length(Regex.scan(~r/`v2:[a-f0-9]+`/, md) |> Enum.uniq()) == 2
    refute md =~ @controller

    shuffled =
      Jason.decode!(head)
      |> Map.update!("findings", &Enum.reverse/1)
      |> Map.update!("rules", &Enum.reverse/1)
      |> Jason.encode!()

    assert {^md, 1} = ReviewSummary.compare(@empty, base, shuffled)
  end

  test "expiry and absence remain distinct from new or changed evidence", %{tmp_dir: root} do
    File.cp_r!(fixture_path("quality"), root)
    %{"entries" => [first | rest]} = export(root) |> Jason.decode!()

    trusted =
      Jason.encode!(%{version: 2, entries: [Map.put(first, "expires", "2030-01-02") | rest]})

    base = report(root, trusted, as_of: ~D[2030-01-01])

    edit(
      root,
      "defp other_field(value), do: File.read(value)",
      "defp other_field(value), do: value"
    )

    head = report(root, trusted, as_of: ~D[2030-01-02])
    assert {md, 1} = ReviewSummary.compare(trusted, base, head)
    assert md =~ "0 new findings · 0 evidence changes · 1 review-only change"
    assert md =~ "1 only in base"
    assert md =~ "| Head | 13 | 0 | 1 | 1 | 0 |"
    assert md =~ "accepted → expired"
    refute md =~ "PRIVATE"
  end

  test "legacy event aliases refer to the current occurrence in both scans", %{tmp_dir: root} do
    File.cp_r!(fixture_path("field_selection"), root)
    trusted = File.read!("test/fixtures/compatibility/187f7ce_field_reviews.json")
    base = report(root, trusted)
    [{old, current}] = Map.to_list(Jason.decode!(base)["baseline"]["aliases"])
    edit(root, ~s|payload["title"]|, ~s|"fixed"|, "lib/preview_live.ex")
    head = report(root, trusted)
    assert {md, 1} = ReviewSummary.compare(trusted, base, head)
    assert md =~ "0 new findings · 1 evidence change"
    assert md =~ String.slice(current, 0, 15)
    refute md =~ String.slice(old, 0, 15)
    assert md =~ "event_path"
    assert md =~ "path lost"
  end

  test "an existing high finding still fails and a new low finding can pass", %{tmp_dir: root} do
    {trusted, base} = reviewed_base(root)

    File.write!(
      Path.join(root, "lib/new.ex"),
      "defmodule New do\n  def read(path), do: File.read(path)\nend"
    )

    head = report(root, trusted)
    assert {md, 0} = ReviewSummary.compare(trusted, base, head)
    assert md =~ "1 new"
    assert md =~ "### New findings"
    assert md =~ "unreviewed"
    assert md =~ "low"

    edit(root, @caller, @request)
    failing = report(root, trusted)
    assert {md, 1} = ReviewSummary.compare(trusted, failing, failing)
    assert md =~ "0 new findings · 0 evidence changes"
    assert {md, 0} = ReviewSummary.compare(trusted, failing, head)
    assert md =~ "path lost"
  end

  test "partial coverage stays visible even with a passing non-strict scan", %{tmp_dir: root} do
    {trusted, base} = reviewed_base(root, strict: false)
    File.write!(Path.join(root, "lib/broken.ex"), "def PRIVATE(")
    partial = report(root, trusted, strict: false)
    assert Jason.decode!(partial)["policy"]["exit_status"] == 0
    md = unavailable(trusted, base, partial)
    assert md =~ "| Head | partial | 2 / 3 | 0 / 0 | high | 0 |"
    assert md =~ "unparseable at "
    assert md =~ "lib/broken.ex"
    strict = report(root, trusted)

    assert unavailable(trusted, strict, base) =~
             "| Base | partial | 2 / 3 | 0 / 0 | high, strict | 2 |"

    assert unavailable(trusted, nil, strict) =~ "unparseable"
    assert unavailable(trusted, strict, "{PRIVATE") =~ "unparseable"
  end

  test "unexamined, filtered and incompatible selections cannot produce a delta", %{tmp_dir: root} do
    {trusted, base} = reviewed_base(root)
    only_sql = report(root, trusted, only: ["SQL"])
    md = unavailable(trusted, base, only_sql)
    assert md =~ "unexamined"
    assert md =~ "| Head | 1 | 0 | 0 | 0 | 14 |"

    for opts <- [
          [threshold: :high],
          [skip: true],
          [ignore_files: ["lib/unused.ex"]],
          [ignore_files: [@controller]],
          [include_scripts: true],
          [include_mix_tasks: true],
          [router: nil],
          [exit: :medium],
          [strict: false]
        ] do
      unavailable(trusted, base, report(root, trusted, opts))
    end

    full = report(root, @empty)
    subset = report(root, @empty, only: ["SQL"])
    assert unavailable(@empty, full, subset) =~ "rule sets differ"
    assert {_, 1} = ReviewSummary.compare(@empty, subset, subset)
  end

  test "built-in config exclusions and files outside the rule set remain visible", %{
    tmp_dir: root
  } do
    File.cp_r!(fixture_path("quality"), root)
    File.mkdir!(Path.join(root, "config"))

    for name <- ~w(test dev prod runtime) do
      File.write!(Path.join(root, "config/#{name}.exs"), "import Config\n")
    end

    selected = report(root, @empty, only: ["Traversal", "Config.CSWH"])
    assert {md, 1} = ReviewSummary.compare(@empty, selected, selected)
    assert md =~ "2 ignored, 2 unselected"
    assert md =~ "2 / 6"
  end

  test "an explicit router compares across roots without exporting option paths", %{tmp_dir: dir} do
    left = Path.join(dir, "base")
    right = Path.join(dir, "head")
    File.cp_r!(fixture_path("no_router"), left)
    File.cp_r!(left, right)
    router = "lib/no_router.ex"
    opts = [router: Path.join(left, router), ignore_files: ["PRIVATE_EXCLUSION"]]
    {:ok, report} = Sobelow.scan([root: left] ++ opts)
    inputs = Jason.decode!(Report.render(report, "json-v2"))["inputs"]
    assert %{"baseline_sha256" => nil, "file_exclusions" => 1} = inputs
    refute String.contains?(Jason.encode!(inputs), [left, router, "PRIVATE_EXCLUSION"])

    base = report(left, @empty, router: Path.join(left, router))
    head = report(right, @empty, router: router)
    assert {_, 0} = ReviewSummary.compare(@empty, base, head)
    assert Jason.decode!(base)["inputs"]["router"] == inputs["router"]
  end

  test "workspace comparisons allow an empty shared root and keep occurrences in separate children",
       %{tmp_dir: root} do
    File.mkdir!(Path.join(root, "apps"))

    for name <- ~w(first second) do
      File.cp_r!(fixture_path("no_router"), Path.join([root, "apps", name]))
    end

    opts = [workspace: true, only: ["Traversal"]]
    base = report(root, @empty, opts)

    for name <- ~w(first second) do
      path = Path.join([root, "apps", name, "lib", "input.ex"])
      File.write!(path, "defmodule Input do\n  def read(path), do: File.read(path)\nend")
    end

    head = report(root, @empty, opts)
    assert {md, 0} = ReviewSummary.compare(@empty, base, head)
    assert md =~ "2 new findings"
    assert md =~ "apps/first/lib/input.ex"
    assert md =~ "apps/second/lib/input.ex"
  end

  test "inconsistent report rows and counts, bad inputs and missing metadata fail closed", %{
    tmp_dir: root
  } do
    {trusted, base} = reviewed_base(root)
    edit(root, @caller, @request)
    head = report(root, trusted)
    data = Jason.decode!(head)
    [changed] = data["findings"]
    [hidden | rest] = data["suppressed"]
    [project] = data["projects"]

    for invalid <- [
          Map.delete(data, "inputs"),
          %{data | "schema_version" => 1},
          %{data | "engine" => "legacy"},
          %{data | "sobelow_version" => "other"},
          %{data | "status" => "empty"},
          %{data | "status" => "failed"},
          %{data | "projects" => [%{project | "app" => "other"}]},
          %{data | "projects" => [%{project | "status" => "partial"}]},
          put_in(data, ["coverage", "pending"], 1),
          put_in(data, ["policy", "unsuppressed"], 2),
          put_in(data, ["policy", "displayed"], 0),
          put_in(data, ["policy", "displayed"], 1.0),
          put_in(data, ["policy", "suppressed"], 1),
          put_in(data, ["baseline", "changed"], []),
          put_in(data, ["baseline", "expired"], [changed["id"]]),
          put_in(data, ["baseline", "aliases"], %{changed["id"] => hidden["id"]}),
          %{data | "suppressed" => [%{hidden | "reason" => "inline"} | rest]},
          %{data | "suppressed" => [%{hidden | "id" => changed["id"]} | rest]},
          %{data | "findings" => [put_in(changed, ["location", "file"], "other.ex")]},
          %{data | "findings" => [put_in(changed, ["evidence", "paths"], [])]},
          %{data | "findings" => [put_in(changed, ["evidence", "basis"], "PRIVATE")]},
          %{data | "diagnostics" => [%{"status" => "analysis_limit", "message" => "PRIVATE"}]}
        ] do
      unavailable(trusted, base, Jason.encode!(invalid))
    end

    for missing <- [nil, "", "{PRIVATE", "[]", "{}", ~s({"version":1,"entries":[]})] do
      unavailable(missing, base, head)
      unavailable(trusted, missing, head)
      unavailable(trusted, base, missing)
    end
  end

  test "unsafe Markdown in filenames and arbitrary message fields cannot escape into the summary",
       %{tmp_dir: root} do
    File.cp_r!(fixture_path("no_router"), root)
    base = report(root, @empty, router: nil)
    path = Path.join(root, "lib/a`|\n::warning::@team<details>.ex")
    File.write!(path, "defmodule Private do\n def read(value), do: File.read(value)\nend")
    raw = Jason.decode!(report(root, @empty, router: nil))
    [item] = raw["findings"]
    [diagnostic] = raw["diagnostics"]

    finding =
      Map.merge(item, %{"type" => "PRIVATE", "variable" => "PRIVATE", "source" => "PRIVATE"})

    warning = Map.put(diagnostic, "message", "PRIVATE")
    head = Jason.encode!(%{raw | "findings" => [finding], "diagnostics" => [warning]})
    assert {md, 0} = ReviewSummary.compare(@empty, base, head)
    assert md =~ "lib/a%60%7C%0A%3A%3Awarning%3A%3A%40team%3Cdetails%3E.ex"
    assert md =~ "missing_router"
    refute String.contains?(md, ["PRIVATE", "::warning", "@team", "<details>"])
  end
end
