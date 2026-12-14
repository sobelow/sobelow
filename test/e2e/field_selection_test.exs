defmodule Sobelow.FieldSelectionTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.{FindingLog, Report}
  alias Sobelow.Parse.Flow.Limits

  @app "field_selection"
  @opts [router: :none, strict: true, exit: :high]
  @controller "lib/download_controller.ex"
  @live "lib/preview_live.ex"
  @helper "lib/fields.ex"
  @reviews Path.expand("test/fixtures/compatibility/187f7ce_field_reviews.json")

  # The helper reads only "path". "title" always reaches its own assign,
  # even when the helper cannot return the path. Arguments are zero based.
  @sites [
    {@controller, 10, "SBLW021", 2, :controller},
    {@live, 17, "SBLW019", 0, :event},
    {@live, 18, "SBLW019", 0, :url},
    {@live, 22, "SBLW030", 0, :title},
    {@live, 23, "SBLW030", 0, :assign}
  ]

  @origins %{
    controller: {@controller, 5, "show/2 receives request data"},
    event: {@live, 5, "handle_event/3 receives the event payload"},
    url: {@live, 12, ~s|handle_params/3 receives URL parameter data in params["path"]|},
    assign: {@live, 5, "handle_event/3 receives the event payload"},
    title: {@live, 5, "handle_event/3 receives the event payload"}
  }

  @cases [
    # With "path" present its value can reach each use, independently of "title".
    {:selected, ~s|["title", "path"]|, ~s|["title"]|,
     %{
       controller: {:high, :request_path, true},
       event: {:high, :request_path, true},
       url: {:low, :request_path, true},
       assign: {:low, :event_path, true}
     }},
    # Removing the key forces Map.get/3 to return "index.html".
    {:omitted, ~s|["title"]|, ~s|["path"]|,
     %{
       controller: {:low, :literal_argument, false},
       event: {:low, :literal_argument, false},
       url: {:low, :literal_argument, false},
       assign: {:low, :unresolved, false}
     }},
    # A runtime list establishes neither membership nor absence.
    {:dynamic, ~s|attrs["keys"]|, ~s|attrs["keys"]|,
     %{
       controller: {:medium, :unresolved, false},
       event: {:low, :unresolved, false},
       url: {:low, :unresolved, false},
       assign: {:low, :unresolved, false}
     }}
  ]

  for {name, take, drop, labels} <- @cases, {op, keys} <- [take: take, drop: drop] do
    @tag :tmp_dir
    test "Map.#{op}/2 with #{name} keys", %{tmp_dir: root} do
      File.cp_r!(fixture_path(@app), root)
      helper = Path.join(root, @helper)

      File.write!(
        helper,
        String.replace(
          File.read!(helper),
          ~s|Map.take(["title", "path"])|,
          unquote("Map.#{op}(#{keys})")
        )
      )

      labels = Map.put(unquote(Macro.escape(labels)), :title, {:low, :event_path, true})

      assert {:ok, report} = Sobelow.scan([root: root] ++ @opts)
      assert report.status == :complete
      assert report.diagnostics == []
      assert length(report.findings) == length(@sites)
      assert report.exit_status == unquote(if name == :selected, do: 1, else: 0)

      for {file, line, rule, argument, role} <- @sites do
        assert [item] =
                 Enum.filter(report.findings, &(&1.path == file and &1.vuln_line_no == line))

        assert {role, item.rule.id(), item.argument} == {role, rule, argument}

        assert {item.confidence, item.evidence, item.code_flows != []} == Map.fetch!(labels, role),
               inspect(role)

        if item.code_flows != [], do: assert_path(item, role, unquote(op))
      end

      assert_reviews(report, unquote(name))
    end
  end

  # The frozen scanner knew the title path. It could not establish a path
  # or a default for the other four sites. Only changed evidence reopens.
  defp assert_reviews(report, variant) do
    changed =
      case variant do
        :selected -> [10, 17, 18, 23]
        :omitted -> [10, 17, 18]
        :dynamic -> []
      end

    opts = [root: report.root, baseline: @reviews] ++ @opts
    assert {:ok, reviewed} = Sobelow.scan(opts)
    assert reviewed.status == :complete
    assert reviewed.exit_status == report.exit_status
    assert %{stale: [], expired: [], unexamined: []} = reviewed.baseline
    assert length(reviewed.baseline.matched) == length(@sites) - length(changed)
    assert reviewed.findings == Enum.filter(report.findings, &(&1.vuln_line_no in changed))

    assert Enum.sort(reviewed.baseline.changed) ==
             Enum.sort(Enum.map(reviewed.findings, & &1.semantic_id))

    assert Enum.all?(reviewed.suppressed, &(&1.reason == :baseline))
    assert length(reviewed.suppressed) == length(reviewed.baseline.matched)
  end

  @tag :tmp_dir
  test "an older inline event review follows the same call but cannot suppress a changed path or a duplicate",
       %{tmp_dir: root} do
    File.cp_r!(fixture_path(@app), root)
    file = Path.join(root, @live)
    source = File.read!(file)
    opts = [root: root, baseline: @reviews, only: ["XSS.Raw"]] ++ @opts
    assert {:ok, original} = Sobelow.scan(opts)
    assert [%{finding: %{semantic_id: current, vuln_variable: "@title"}}] = original.suppressed
    assert [old] = original.baseline.matched
    assert original.baseline.aliases == %{old => current}

    File.write!(file, "\n" <> String.replace(source, ~s|payload["title"]|, ~s|"fixed"|))
    assert {:ok, changed} = Sobelow.scan(opts)
    assert old in changed.baseline.changed
    assert changed.baseline.aliases == %{old => current}
    assert [%{semantic_id: ^current, code_flows: []}, _] = changed.findings

    File.write!(file, String.replace(source, "{raw(@title)}", "{raw(@title)} {raw(@title)}"))
    assert {:ok, duplicate} = Sobelow.scan(opts)
    assert duplicate.baseline.stale == [old]
    assert duplicate.suppressed == []
  end

  test "fallback skip hashes and source locations survive new SARIF and text paths" do
    {report, _, stdout, ""} = scan_pair(@app, format: "sarif", router: :none)
    old = for {_, entries} <- FindingLog.log(), {_, item, _} <- entries, do: item

    hashes = fn items ->
      Enum.sort(
        for f <- items,
            do: {f.type, f.vuln_line_no, f.vuln_col_no, f.fingerprint, f.legacy_fingerprint}
      )
    end

    assert hashes.(old) == hashes.(report.findings)
    [legacy] = Jason.decode!(stdout)["runs"]
    assert Enum.count(legacy["results"], & &1["codeFlows"]) == 1

    [run] = Jason.decode!(Report.render(report, "sarif"))["runs"]
    assert length(run["results"]) == length(@sites)
    text = Report.render(report, "txt", verbose: true)

    for row <- run["results"] do
      assert [%{"threadFlows" => [%{"locations" => steps}]}] = row["codeFlows"]

      assert List.last(steps)["location"]["physicalLocation"] ==
               hd(row["locations"])["physicalLocation"]

      for step <- steps, do: assert(text =~ step["location"]["message"]["text"])
    end
  end

  test "a retained path cannot override the response context or decoder options" do
    temp_fixture_file("no_router", "lib/response.ex", """
    defmodule ResponseController do
      use Web, :controller
      alias Map, as: Fields
      import Map, only: [drop: 2]

      def show(conn, params) do
        attrs = Fields.take(params, ["body", "title"]) |> drop(["title"])
        body = Map.fetch!(attrs, "body")
        :erlang.binary_to_term(body, [:safe])
        conn = put_resp_content_type(conn, "application/xml")
        send_resp(conn, 200, body)
      end
    end
    """)

    for {check, arg, grade} <- [{"XSS.SendResp", 2, :low}, {"Misc.BinToTerm", 0, :medium}] do
      opts = [root: fixture_path("no_router"), only: [check]] ++ @opts
      assert {:ok, report} = Sobelow.scan(opts)
      assert report.status == :complete and report.exit_status == 0

      assert [%{argument: ^arg, confidence: ^grade, evidence: :request_path, code_flows: [path]}] =
               report.findings

      messages = Enum.map(path, &elem(&1, 3))
      assert ~s|Map.take/2 keeps field "body"| in messages
      assert ~s|Map.drop/2 keeps field "body"| in messages
      refute Enum.any?(messages, &(&1 =~ "title"))
    end
  end

  test "aliases, local definitions and dynamic list elements cannot impersonate a filter" do
    temp_fixture_file("no_router", "lib/shadow.ex", """
    defmodule ShadowController do
      use Web, :controller
      alias Other.Fields, as: Map

      def show(_, p) do
        first(Map.take(p, ["path"]))
        second(drop(p, ["title"]))
        third(Elixir.Map.take(p, ["path", p["key"]]))
      end

      defp drop(record, keys), do: opaque(record, keys)
      defp first(record), do: File.read(Elixir.Map.get(record, "path", "fixed"))
      defp second(record), do: File.read(Elixir.Map.get(record, "path", "fixed"))
      defp third(record), do: File.read(Elixir.Map.get(record, "path", "fixed"))
    end
    """)

    assert {:ok, report} = Sobelow.scan([root: fixture_path("no_router")] ++ @opts)
    assert report.status == :complete and report.exit_status == 0
    assert length(report.findings) == 3

    for item <- report.findings do
      assert %{confidence: :medium, evidence: :unresolved, code_flows: []} = item
    end
  end

  test "a whole map assigned to a socket exposes only retained fields in external HEEx" do
    temp_fixture_file("no_router", "lib/form_live.ex", """
    defmodule FormLive do
      use Phoenix.LiveView
      def handle_event("preview", payload, socket) do
        fields = payload |> Map.drop(["private"]) |> Map.take(["private", "body"])
        {:noreply, assign(socket, :form, fields)}
      end
    end
    """)

    temp_fixture_file("no_router", "lib/form_live.html.heex", """
    {raw(@form["body"])}
    {raw(@form["private"])}
    {raw(@form["other"])}
    """)

    opts = [root: fixture_path("no_router"), only: ["XSS.Raw"]] ++ @opts
    assert {:ok, report} = Sobelow.scan(opts)
    assert report.status == :complete and report.exit_status == 0

    assert [
             %{vuln_line_no: 1, evidence: :event_path, code_flows: [path]},
             %{vuln_line_no: 2, evidence: :template_expression, code_flows: []},
             %{vuln_line_no: 3, evidence: :template_expression, code_flows: []}
           ] = report.findings

    assert Enum.count(path, &(elem(&1, 3) =~ ~s|keeps field "body"|)) == 2
  end

  for {op, retained} <- [take: "path", drop: "other"] do
    @tag :tmp_dir
    test "Map.#{op}/2 respects the field budget, including after a snapshot hit", %{tmp_dir: root} do
      check_limit(root, unquote(op), unquote(retained))
    end
  end

  defp check_limit(root, op, key) do
    File.cp_r!(fixture_path(@app), root)
    file = Path.join(root, @helper)
    source = File.read!(file)
    limit = Limits.bound(:fields)
    keys = Enum.map_join(1..(limit - 2), ", ", &to_string/1)

    write = fn extra ->
      File.write!(
        file,
        String.replace(
          source,
          ~s|Map.take(["title", "path"])|,
          ~s|Map.#{op}([#{keys}, "#{key}", "#{key}"#{extra}])|
        )
      )
    end

    write.("")
    assert {:ok, initial} = Sobelow.scan([root: root, snapshot: true] ++ @opts)
    assert initial.status == :complete
    assert initial.exit_status == 1
    write.(", :extra")
    assert {:ok, partial} = Sobelow.scan([root: root, snapshot: initial.snapshot] ++ @opts)
    assert partial.status == :partial
    assert partial.exit_status == 2
    assert partial.stats.ast_parses == 1
    assert length(partial.findings) == length(@sites)
    refute Enum.any?(partial.findings, &(&1.evidence in [:literal_argument, :request_path]))

    assert Enum.sort(
             Enum.map(partial.diagnostics, &{Path.basename(&1.file), &1.line, &1.limit, &1.value})
           ) ==
             [
               {"download_controller.ex", 5, :fields, limit},
               {"preview_live.ex", 5, :fields, limit},
               {"preview_live.ex", 12, :fields, limit}
             ]

    opts = Keyword.merge(@opts, root: root, snapshot: partial.snapshot, strict: false)
    assert {:ok, replay} = Sobelow.scan(opts)
    assert replay.status == :partial
    assert replay.exit_status == 0
    assert replay.diagnostics == partial.diagnostics
    assert replay.findings == partial.findings
    assert Map.get(replay.stats, :ast_parses, 0) == 0
  end

  defp assert_path(item, role, op) do
    assert [steps] = item.code_flows
    {file, line, message} = Map.fetch!(@origins, role)
    assert {origin, ^line, _, ^message} = hd(steps)
    assert String.ends_with?(origin, file)
    {target, last_line, column, last} = List.last(steps)
    assert {target, last_line, column} == {item.filename, item.vuln_line_no, item.vuln_col_no}

    if role == :title do
      assert last =~ "@title"
      refute Enum.any?(steps, &String.ends_with?(elem(&1, 0), @helper))
    else
      assert Enum.any?(steps, fn {source, number, _, text} ->
               String.ends_with?(source, @helper) and number == 4 and
                 text =~ "Map.#{op}/2" and text =~ ~s|"path"| and not (text =~ "title")
             end)

      assert Enum.any?(steps, &(elem(&1, 3) =~ "path/1 returns"))

      if role == :assign do
        assert Enum.any?(steps, &(elem(&1, 3) =~ "assign stores the event value in @path"))
        assert last =~ "raw outputs the @path assign"
      else
        assert last =~ "argument #{item.argument + 1} here"
      end
    end
  end
end
