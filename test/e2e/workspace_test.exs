defmodule Sobelow.WorkspaceTest do
  use ExUnit.Case, async: false

  alias Sobelow.{Baseline, Report, ScanError}
  import ExUnit.CaptureIO

  @moduletag :tmp_dir
  setup %{tmp_dir: root} do
    for app <- ~w(alpha beta) do
      child = Path.join([root, "apps", app])
      File.mkdir_p!(Path.join(child, "lib"))

      File.write!(Path.join(child, "mix.exs"), """
      raise "mix.exs must not run"
      defmodule Project do
        def project, do: [app: :#{app}]
      end
      """)

      File.write!(Path.join(child, "lib/shared.ex"), """
      defmodule Shared do
        def read(path), do: File.read(path)
      end
      defmodule Web.Router do
        use Phoenix.Router
        pipeline :web do
          plug :fetch_session
        end
      end
      defmodule Web.Endpoint do
        use Phoenix.Endpoint, otp_app: :#{app}
        socket "/ws", UserSocket, websocket: true
      end
      """)
    end

    File.mkdir_p!(Path.join(root, "config"))

    File.write!(Path.join(root, "config/config.exs"), """
    import Config
    config :alpha, Web.Endpoint, check_origin: false
    config :beta, Web.Endpoint, check_origin: true
    """)

    File.write!(Path.join(root, "mix.lock"), ~s(%{ecto: {:hex, :ecto, "2.2.0"}}))
    {:ok, root: root}
  end

  test "project checks only join callers and decoders within one child", %{root: root} do
    caller = """
    defmodule Routes do
      def read(conn), do: Archive.decode(conn.params["body"])
    end
    """

    decoder = """
    defmodule Archive do
      def decode(value), do: Plug.Crypto.non_executable_binary_to_term(value, [:safe])
    end
    """

    opts = [root: root, workspace: true, only: ["Misc.BinToTerm"], skip: true, exit: :high]
    File.write!(Path.join(root, "apps/alpha/lib/caller.ex"), caller)
    File.write!(Path.join(root, "apps/beta/lib/decoder.ex"), decoder)
    assert {:ok, split} = Sobelow.scan([snapshot: true] ++ opts)
    assert split.status == :complete and split.exit_status == 0
    assert split.findings == []

    File.write!(Path.join(root, "apps/alpha/lib/decoder.ex"), decoder)
    File.write!(Path.join(root, "apps/beta/lib/caller.ex"), caller)
    assert {:ok, joined} = Sobelow.scan([snapshot: split.snapshot] ++ opts)
    assert joined.exit_status == 1
    assert [alpha, beta] = joined.findings
    assert alpha.path == "apps/alpha/lib/decoder.ex"
    assert beta.path == "apps/beta/lib/decoder.ex"
    assert alpha.fingerprint == beta.fingerprint
    refute alpha.semantic_id == beta.semantic_id

    for {finding, app} <- [{alpha, "alpha"}, {beta, "beta"}] do
      assert [[{from, _, _, _}, {to, _, _, _}]] = finding.code_flows
      assert String.ends_with?(from, "apps/#{app}/lib/caller.ex")
      assert String.ends_with?(to, "apps/#{app}/lib/decoder.ex")
    end

    File.write!(Path.join(root, "apps/alpha/.sobelow-skips"), alpha.legacy_fingerprint)
    assert {:ok, skipped} = Sobelow.scan([snapshot: joined.snapshot] ++ opts)
    assert skipped.findings == [beta]
    assert [%{reason: :legacy_fingerprint, finding: hidden}] = skipped.suppressed
    assert hidden.semantic_id == alpha.semantic_id
  end

  test "children stay isolated and the root lockfile contributes once", %{root: root} do
    opts = [root: root, workspace: true, only: ~w(Traversal Config.CSRF Config.CSWH Vuln.Ecto)]
    assert {:ok, report} = Sobelow.scan(opts)
    assert report.status == :complete
    assert report.diagnostics == []
    assert Enum.map(report.projects, & &1.path) == [".", "apps/alpha", "apps/beta"]
    assert Enum.map(report.projects, & &1.app) == [nil, "alpha", "beta"]

    assert Enum.frequencies_by(report.findings, & &1.rule) == %{
             Sobelow.Traversal.FileModule => 2,
             Sobelow.Config.CSRF => 2,
             Sobelow.Config.CSWH => 1,
             Sobelow.Vuln.Ecto => 1
           }

    assert Enum.find(report.findings, &(&1.rule == Sobelow.Config.CSWH)).path ==
             "apps/alpha/lib/shared.ex"

    assert [alpha, beta] =
             Enum.filter(report.findings, &(&1.rule == Sobelow.Traversal.FileModule))

    assert alpha.fingerprint == beta.fingerprint
    assert alpha.semantic_id != beta.semantic_id
    assert {:ok, single} = Sobelow.scan(root: Path.join(root, "apps/alpha"), only: ["Traversal"])
    assert hd(single.findings).fingerprint == alpha.fingerprint

    File.write!(Path.join(root, "apps/alpha/.sobelow-skips"), alpha.fingerprint)
    assert {:ok, skipped} = Sobelow.scan([skip: true] ++ opts)
    assert [%{reason: :fingerprint, finding: hidden}] = skipped.suppressed
    assert hidden.path == alpha.path
    assert beta in skipped.findings

    assert {:ok, json} = Baseline.export(report, owner: "team", reason: "test")
    File.write!(Path.join(root, "baseline.json"), json)
    assert {:ok, reviewed} = Sobelow.scan([baseline: "baseline.json"] ++ opts)
    assert length(reviewed.suppressed) == 6
    assert reviewed.findings == []
  end

  test "the CLI reports each project and applies root-relative exclusions", %{root: root} do
    output =
      capture_io(fn ->
        Mix.Tasks.Sobelow.run([
          "--no-config",
          "--engine",
          "next",
          "--root",
          root,
          "--workspace",
          "--router",
          ":none",
          "--only",
          "Traversal",
          "--ignore-files",
          "apps/beta/lib/shared.ex",
          "--format",
          "json-v2"
        ])
      end)
      |> Jason.decode!()

    assert length(output["projects"]) == 3
    assert output["coverage"]["ignored"] == 1
    assert [%{"location" => %{"file" => "apps/alpha/lib/shared.ex"}}] = output["findings"]
  end

  test "an invalid child or lockfile leaves sibling findings available", %{root: root} do
    File.write!(Path.join(root, "apps/alpha/mix.exs"), "defmodule Missing do")
    File.write!(Path.join(root, "mix.lock"), "invalid()")
    assert {:ok, report} = Sobelow.scan(root: root, workspace: true, strict: true)
    assert report.status == :partial
    assert report.exit_status == 2
    assert Enum.map(report.projects, & &1.status) == [:partial, :failed, :complete]
    assert Enum.any?(report.findings, &(&1.path == "apps/beta/lib/shared.ex"))
    assert Enum.any?(report.diagnostics, &(&1.status == :analysis_error))
    assert Enum.any?(report.diagnostics, &(&1.status == :unparseable))
    assert {:error, %ScanError{}} = Baseline.export(report, owner: "team", reason: "test")
    assert %{"status" => "partial"} = Report.render(report, "json-v2") |> Jason.decode!()
  end

  test "invalid UTF-8 in a child descriptor leaves siblings available and can recover", %{
    root: root
  } do
    path = Path.join(root, "apps/alpha/mix.exs")
    good = File.read!(path)
    opts = [root: root, workspace: true, strict: true]
    assert {:ok, first} = Sobelow.scan([snapshot: true] ++ opts)

    File.write!(path, <<254>> <> "PRIVATE_DESCRIPTOR")
    assert {:ok, partial} = Sobelow.scan([snapshot: first.snapshot] ++ opts)
    assert partial.status == :partial
    assert partial.exit_status == 2
    assert Enum.map(partial.projects, & &1.status) == [:complete, :failed, :complete]
    assert [%{file: ^path, status: :analysis_error}] = partial.diagnostics
    assert Enum.any?(partial.findings, &(&1.path == "apps/beta/lib/shared.ex"))
    refute Report.render(partial, "json-v2") =~ "PRIVATE_DESCRIPTOR"

    File.write!(path, good)
    assert {:ok, restored} = Sobelow.scan([snapshot: partial.snapshot] ++ opts)
    assert Report.render(restored, "json-v2") == Report.render(first, "json-v2")
  end

  test "an explicit workspace must contain at least one child", %{root: root} do
    assert {:error, %ScanError{}} =
             Sobelow.scan(root: Path.join(root, "apps/alpha"), workspace: true)
  end

  test "unreadable children cannot disappear from a strict workspace or its snapshot", %{
    root: root
  } do
    alpha = Path.join(root, "apps/alpha")
    mixfile = Path.join(alpha, "mix.exs")
    File.mkdir!(Path.join(root, "apps/unrelated"))
    File.write!(Path.join(root, "apps/README"), "workspace")
    opts = [root: root, workspace: true, strict: true]
    assert {:ok, first} = Sobelow.scan([snapshot: true] ++ opts)
    assert first.status == :complete
    assert length(first.projects) == 3

    File.chmod!(alpha, 0o000)
    on_exit(fn -> File.chmod(alpha, 0o700) end)

    assert {:ok, partial} = Sobelow.scan([snapshot: first.snapshot] ++ opts)
    assert partial.status == :partial
    assert partial.exit_status == 2
    assert Enum.map(partial.projects, & &1.status) == [:complete, :failed, :complete]
    assert partial.counts.unreadable == 1
    assert [%{status: :unreadable, file: ^mixfile}] = partial.diagnostics
    assert Enum.any?(partial.findings, &(&1.path == "apps/beta/lib/shared.ex"))
    assert {:error, %ScanError{}} = Baseline.export(partial, owner: "team", reason: "test")

    File.chmod!(alpha, 0o700)
    assert {:ok, restored} = Sobelow.scan([snapshot: partial.snapshot] ++ opts)
    assert Report.render(restored, "json-v2") == Report.render(first, "json-v2")
  end

  test "a dangling child descriptor is reported alongside readable siblings", %{root: root} do
    path = Path.join(root, "apps/beta/mix.exs")
    File.rm!(path)
    File.ln_s!("absent.exs", path)
    assert {:ok, report} = Sobelow.scan(root: root, workspace: true, strict: true)
    assert report.status == :partial
    assert [%{status: :unreadable, file: ^path}] = report.diagnostics
    assert report.exit_status == 2
    assert Enum.any?(report.findings, &(&1.path == "apps/alpha/lib/shared.ex"))
  end

  @tag :windows
  test "a workspace cannot write a report or baseline over a child's config or skips", %{
    root: root
  } do
    cli = ["--root", root, "--no-config", "--workspace", "--format", "json-v2"]
    skips = Path.join(root, "apps/alpha/.sobelow-skips")
    File.write!(skips, "reviewed\n")
    link = Path.join(root, "report")
    File.ln_s!(skips, link)
    config = "apps/beta/.sobelow-conf"
    create = ["--write-baseline", config, "--baseline-owner", "team", "--baseline-reason", "test"]

    for args <- [["--out", skips], ["--out", link], create] do
      assert_raise Mix.Error, ~r/Reserve/, fn -> Mix.Tasks.Sobelow.run(cli ++ args) end
    end

    assert File.read!(skips) == "reviewed\n"
    refute File.exists?(Path.join(root, config))

    output = Path.join(root, "apps/alpha/report.json")
    assert capture_io(fn -> Mix.Tasks.Sobelow.run(cli ++ ["--out", output]) end) == ""
    assert Jason.decode!(File.read!(output))["status"] == "complete"
  end
end
