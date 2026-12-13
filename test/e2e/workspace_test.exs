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
    assert {:error, %ScanError{}} = Baseline.export(report, [])
    assert %{"status" => "partial"} = Report.render(report, "json-v2") |> Jason.decode!()
  end

  test "an explicit workspace must contain at least one child", %{root: root} do
    assert {:error, %ScanError{}} =
             Sobelow.scan(root: Path.join(root, "apps/alpha"), workspace: true)
  end
end
