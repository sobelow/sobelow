defmodule Sobelow.RuleOutcomesTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.{Report, RuleRunner, Scan}

  @moduletag :tmp_dir
  @invalid "defmodule Example do\n  def :invalid, do: :private_value\nend"

  defmodule FailingPack do
    def manifest, do: %{namespace: "FailingPack", sobelow: ">= 0.0.0", rules: [__MODULE__]}

    def definition do
      %{
        id: "FailingPack/failure",
        name: "FailingPack.Failure",
        description: "Failed input",
        inputs: [:function, :template, :pipeline]
      }
    end

    def check(%{kind: :function}), do: raise("private_value")
    def check(%{kind: :template}), do: throw(:private_value)
    def check(%{kind: :pipeline}), do: exit(:private_value)
  end

  setup %{tmp_dir: root} do
    File.cp!(Path.join(fixture_path("no_router"), "mix.exs"), Path.join(root, "mix.exs"))
    File.mkdir!(Path.join(root, "lib"))
    {:ok, opts: [root: root, only: ["Traversal.FileModule"], router: :none]}
  end

  test "a parsed file cannot make a failed built-in check pass", %{opts: opts} do
    File.write!(Path.join(opts[:root], "lib/invalid.ex"), @invalid)

    for strict <- [false, true] do
      assert {:ok, report} = Sobelow.scan([strict: strict] ++ opts)
      assert report.counts.scanned == 1
      assert report.status == :failed
      assert report.exit_status == 2
      assert [%{status: :failed}] = report.projects
      assert [%{status: :analysis_error}] = report.diagnostics
      assert report.stats.checks_failed == 1
      assert Map.get(report.stats, :checks_run, 0) == 0
      refute Report.render(report, "json-v2") =~ "private_value"
    end
  end

  test "fresh and reused successes retain partial coverage and the exit policy", %{opts: opts} do
    File.write!(Path.join(opts[:root], "lib/valid.ex"), "def read(p), do: File.read(p)")
    assert {:ok, first} = Sobelow.scan([incremental: true] ++ opts)
    assert first.status == :complete
    File.write!(Path.join(opts[:root], "lib/invalid.ex"), @invalid)

    for {cache, counter} <- [{false, :checks_run}, {first.incremental, :checks_reused}],
        {policy, code} <- [{[], 0}, {[exit: :low], 1}, {[strict: true, exit: :low], 2}] do
      assert {:ok, report} = Sobelow.scan([incremental: cache] ++ policy ++ opts)
      assert report.status == :partial
      assert report.exit_status == code
      assert report.findings == first.findings
      assert report.stats.checks_failed == 1
      assert report.stats[counter] == 1
      assert report.incremental == nil
    end
  end

  test "no applicable definitions and a parse error are distinct from rule failures", %{
    opts: opts
  } do
    File.write!(Path.join(opts[:root], "lib/empty.ex"), "defmodule Empty do end")
    assert {:ok, %{status: :empty, exit_status: 2}} = Sobelow.scan(opts)

    File.write!(Path.join(opts[:root], "lib/broken.ex"), "def broken(")
    assert {:ok, %{status: :partial, exit_status: 0}} = Sobelow.scan(opts)
    assert {:ok, %{status: :partial, exit_status: 2}} = Sobelow.scan([strict: true] ++ opts)
  end

  test "an examined router with no pipelines counts alongside a failed function check", %{
    tmp_dir: root
  } do
    File.write!(Path.join(root, "lib/router.ex"), """
    defmodule Example.Router do
      use Phoenix.Router
      def helper, do: :ok
    end
    """)

    for {strict, code} <- [{false, 0}, {true, 2}] do
      assert {:ok, report} =
               Sobelow.scan(
                 root: root,
                 rule_packs: [FailingPack],
                 only: ["FailingPack"],
                 strict: strict
               )

      assert %{checks_run: 1, checks_failed: 1} = report.stats
      assert report.status == :partial
      assert report.exit_status == code
    end
  end

  test "custom failures identify the same inputs for every root spelling", %{tmp_dir: root} do
    File.write!(Path.join(root, "lib/code.ex"), "def one, do: 1\ndef two, do: 2")
    File.write!(Path.join(root, "lib/page.html.eex"), "<%= @title %>")

    File.write!(Path.join(root, "lib/router.ex"), """
    defmodule Example.Router do
      use Phoenix.Router
      pipeline :browser do
        plug :fetch_session
      end
    end
    """)

    files = ~w(lib/code.ex lib/page.html.eex lib/router.ex)
    paths = Enum.map(files, &Path.join(root, &1))

    for {cwd, target} <- [{root, "."}, {Path.dirname(root), Path.basename(root)}, {root, root}] do
      File.cd!(cwd, fn ->
        assert {:ok, report} =
                 Sobelow.scan(root: target, rule_packs: [FailingPack], only: ["FailingPack"])

        assert report.status == :failed
        assert report.exit_status == 2
        assert report.stats.checks_failed == 4
        assert Enum.map(report.diagnostics, & &1.file) == paths
        assert Enum.all?(report.diagnostics, &(&1.rule_id == "FailingPack/failure"))
        json = Report.render(report, "json-v2")
        refute json =~ "private_value"
        assert Enum.map(Jason.decode!(json)["diagnostics"], & &1["file"]) == files
      end)
    end
  end

  test "filename-only inputs retain their supplied paths on failure" do
    rules = Sobelow.RulePack.Registry.register!([FailingPack])
    file = %{filename: "lib/code.ex", controller?: false}
    fun = quote(do: def(hello(), do: :ok))
    template = %{filename: "lib/page.html.eex", ast: [:ok]}

    Scan.with_scan(fn ->
      assert RuleRunner.functions(rules, fun, file, ".", nil, []) == []
      assert RuleRunner.templates(rules, template, ".") == []
      assert Enum.map(Scan.report().diagnostics, & &1.file) == [file.filename, template.filename]
    end)
  end
end
