defmodule Sobelow.SourceFactsTest do
  use Sobelow.ScanCase, async: false
  alias Sobelow.{Report, Scan}

  test "top-level scripts keep aliases and original locations without executing or double scanning" do
    root = fixture_path("no_router")

    source = """
    raise "this file must never run"
    alias File, as: Storage
    path = System.get_env("EXAMPLE_PATH")
    path |> Storage.read()
    defmodule Reader do
      def read(p), do: File.read(p)
    end
    quote do
      File.read(ignored)
    end
    """

    file = temp_fixture_file("no_router", "scripts/example.exs", source)
    temp_fixture_file("no_router", "priv/module.exs", "defmodule Empty do end")
    temp_fixture_file("no_router", "lib/empty.exs", "")
    temp_fixture_file("no_router", "lib/broken.exs", "def incomplete(")

    assert {:ok, %{findings: []}} = Sobelow.scan(root: root)
    assert {:ok, report} = Sobelow.scan(root: root, include_scripts: true)

    assert [
             %{filename: ^file, fun_name: "", vuln_line_no: 4},
             %{fun_name: :read, vuln_line_no: 6}
           ] =
             report.findings

    text = Report.render(report, "txt", verbose: true)
    refute text =~ "__sobelow_script__"
    assert text =~ "Storage.read()"

    assert {:ok, %{findings: []}} =
             Sobelow.scan(
               root: root,
               include_scripts: true,
               ignore_files: ["scripts/example.exs"]
             )
  end

  test "a single definition in a block can receive a skip without rewriting literals" do
    temp_fixture_file("no_router", "lib/only.ex", """
    defmodule Only do
      # sobelow_skip ["Traversal"]
      def read(p), do: File.read(p)
    end
    """)

    {:ok, report} = Sobelow.scan(root: fixture_path("no_router"), skip: true)
    assert report.findings == []
    assert [%{reason: :inline}] = report.suppressed
  end

  test "shared lexical facts cover sources and config exactly once per scan" do
    root = fixture_path("basic")
    assert {:ok, report} = Sobelow.scan(root: root)
    assert report.stats.lexical_indexes == 5
    assert report.stats.ast_parses == 6
    assert report.counts.scanned == 6
  end

  test "secret coordinates come from one unchanged AST even with repeated literal values" do
    path =
      temp_fixture_file("basic", "config/positions.exs", ~S"""
      config :basic,
        password: "EXAMPLE"
      config :basic,
        signing_secret: "EXAMPLE"
      config :basic,
        password: "ESCAPED \" VALUE"
      """)

    Scan.with_scan(fn ->
      Scan.configure_request(%Sobelow.Request{})
      assert Sobelow.Parse.ast(path) == Code.string_to_quoted!(File.read!(path), columns: true)
      found = Sobelow.Config.Secrets.findings(Path.dirname(path) <> "/", [Path.basename(path)])
      assert Enum.sort(Enum.map(found, & &1.vuln_line_no)) == [2, 4, 5]
      assert Scan.stats().ast_parses == 1
      assert Scan.stats().source_reads == 1
      refute inspect(found) =~ "EXAMPLE"
    end)
  end
end
