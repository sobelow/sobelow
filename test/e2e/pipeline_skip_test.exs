defmodule Sobelow.PipelineSkipTest do
  @moduledoc """
  End-to-end coverage for `# sobelow_skip` comments on Phoenix router pipelines.

  The unit tests in `test/config` exercise `Config.get_unskipped_pipelines/2`
  directly. These drive the whole `Sobelow.run/0` pipeline, which is what
  actually rewrites the comment into a `@sobelow_skip` attribute and honours it.
  """
  use Sobelow.ScanCase

  @router_path "lib/basic_web/router.ex"

  @scope """

    scope "/", BasicWeb do
      pipe_through(:browser)

      get("/", PageController, :index)
    end
  """

  defp router(skip_comment, tail \\ @scope) do
    """
    defmodule BasicWeb.Router do
      use BasicWeb, :router

      #{skip_comment}
      pipeline :browser do
        plug(:accepts, ["html"])
        plug(:fetch_session)
      end
    #{tail}end
    """
  end

  defp pipeline_checks(comment, skip \\ true) do
    temp_fixture_file("basic", @router_path, router(comment))
    finding_modules(scan("basic", skip: skip))
  end

  defp download_router(position) do
    directive = ~s|# sobelow_skip ["Traversal.SendFile"]\n  |

    {pipeline, function} =
      case position do
        :pipeline -> {directive, ""}
        :function -> {"", directive}
      end

    temp_fixture_file("basic", @router_path, """
    defmodule BasicWeb.Router do
      use BasicWeb, :router

      #{pipeline}pipeline :browser do
        plug(:accepts, ["html"])
        plug(:fetch_session)
      end

      #{function}def download(conn, %{"path" => path}) do
        send_file(conn, 200, path)
      end
    end
    """)
  end

  test "the unmodified router reports CSRF and Headers under --skip" do
    mods = finding_modules(scan("basic", skip: true))

    assert "Config.CSRF" in mods
    assert "Config.Headers" in mods
  end

  test "a pipeline skip comment suppresses only the listed checks" do
    mods = pipeline_checks(~s(# sobelow_skip ["Config.CSRF"]))

    refute "Config.CSRF" in mods
    assert "Config.Headers" in mods
  end

  test "a pipeline skip comment can list several checks" do
    mods = pipeline_checks(~s(# sobelow_skip ["Config.CSRF", "Config.Headers"]))

    refute "Config.CSRF" in mods
    refute "Config.Headers" in mods
  end

  test "the parent `Config` module suppresses every Config check on the pipeline" do
    mods = pipeline_checks(~s(# sobelow_skip ["Config"]))

    refute "Config.CSRF" in mods
    refute "Config.Headers" in mods
  end

  test "a pipeline skip comment is ignored without --skip" do
    mods = pipeline_checks(~s(# sobelow_skip ["Config.CSRF", "Config.Headers"]), false)

    assert "Config.CSRF" in mods
    assert "Config.Headers" in mods
  end

  test "a function annotation between a skip and a pipeline breaks the association" do
    assert "Config.CSRF" in pipeline_checks(~s|# sobelow_skip ["Config.CSRF"]\n  @doc false|)
  end

  test "an unrelated check listed on a pipeline does not suppress the pipeline" do
    mods = pipeline_checks(~s(# sobelow_skip ["XSS.Raw"]))

    assert "Config.CSRF" in mods
    assert "Config.Headers" in mods
  end

  test "a pipeline skip does not leak onto the next function in the router" do
    download_router(:pipeline)

    assert router_finding?(scan("basic", skip: true), "Traversal.SendFile"),
           "the skip belonged to the pipeline, so `download/2` must still be scanned"
  end

  # The reproduction from https://github.com/sobelow/sobelow/issues/27: a real
  # router has more than one pipeline, and the skip has to land on the annotated
  # one only.
  test "a pipeline skip does not carry over to the next pipeline" do
    router = """
    defmodule BasicWeb.Router do
      use BasicWeb, :router

      # sobelow_skip ["Config.CSRF"]
      pipeline :annotated do
        plug(:accepts, ["html"])
        plug(:fetch_session)
      end

      pipeline :unannotated do
        plug(:accepts, ["html"])
        plug(:fetch_session)
      end
    end
    """

    temp_fixture_file("basic", @router_path, router)

    pipelines =
      scan("basic", skip: true)
      |> findings_for("Config.CSRF")
      |> Enum.map(& &1["pipeline"])

    assert pipelines == ["unannotated"]
  end

  # Comments and blank lines do not appear in the AST, so the rewritten
  # `@sobelow_skip` attribute is still the statement immediately before the
  # pipeline. Worth pinning: routers are often written this way.
  test "a blank line between the comment and the pipeline does not break the association" do
    temp_fixture_file("basic", @router_path, router(~s|# sobelow_skip ["Config.CSRF"]\n|, ""))

    refute "Config.CSRF" in finding_modules(scan("basic", skip: true))
  end

  test "a function-level skip in the router still works" do
    download_router(:function)

    refute router_finding?(scan("basic", skip: true), "Traversal.SendFile")
  end

  # The spacing around the marker and inside the list carries no meaning, so
  # being strict about it only produced comments that looked right and did
  # nothing. Each of these used to be ignored in silence.
  describe "skip comment spacing" do
    for {name, comment} <- [
          {"no space after the hash", ~S(#sobelow_skip ["Config.CSRF"])},
          {"several spaces after the hash", ~S(#   sobelow_skip ["Config.CSRF"])},
          {"no space before the list", ~S(# sobelow_skip["Config.CSRF"])},
          {"several spaces before the list", ~S(# sobelow_skip   ["Config.CSRF"])},
          {"padding inside the list", ~S(# sobelow_skip [ "Config.CSRF" ])},
          {"a space before the comma", ~S(# sobelow_skip ["Config.CSRF" , "Config.CSP"])},
          {"no space after the comma", ~S(# sobelow_skip ["Config.CSRF","Config.CSP"])},
          {"a trailing comma", ~S(# sobelow_skip ["Config.CSRF",])}
        ] do
      test "is tolerated: #{name}" do
        refute "Config.CSRF" in pipeline_checks(unquote(comment))
      end
    end
  end

  describe "a skip comment that cannot be read" do
    test "a single-quoted directive warns once at its location and leaves the finding visible" do
      temp_fixture_file("basic", @router_path, router(~S(# sobelow_skip ['Config.CSRF'])))

      {stdout, stderr} = scan_io("basic", skip: true)

      assert stderr =~ "#{@router_path}:4: could not read this `# sobelow_skip` comment"
      assert stderr =~ ~S(# sobelow_skip ["Config.CSRF"])
      assert "Config.CSRF" in finding_modules(Jason.decode!(stdout))

      warnings =
        stderr
        |> String.split("\n")
        |> Enum.count(&(&1 =~ "could not read this `# sobelow_skip` comment"))

      assert warnings == 1
    end

    test "covers a list broken across several comment lines" do
      comment = ~s|# sobelow_skip [\n  #   "Config.CSRF"\n  # ]|
      temp_fixture_file("basic", @router_path, router(comment, ""))

      {_stdout, stderr} = scan_io("basic", skip: true)

      assert stderr =~ "#{@router_path}:4: could not read this `# sobelow_skip` comment"
    end
  end

  describe "no warning is emitted" do
    test "for a comment that was understood" do
      temp_fixture_file("basic", @router_path, router(~S(# sobelow_skip ["Config.CSRF"])))

      {_stdout, stderr} = scan_io("basic", skip: true)

      refute stderr =~ "could not read"
    end

    test "without --skip, where skip comments are not read at all" do
      temp_fixture_file("basic", @router_path, router(~S(# sobelow_skip ['Config.CSRF'])))

      {_stdout, stderr} = scan_io("basic", skip: false)

      refute stderr =~ "could not read"
    end

    for comment <- [
          "# Suppress a check on a pipeline with a # sobelow_skip comment.",
          "# sobelow_skip is a marker."
        ] do
      test "for prose without a directive list: #{comment}" do
        temp_fixture_file("basic", @router_path, router(unquote(comment), ""))
        {stdout, stderr} = scan_io("basic", skip: true)

        refute stderr =~ "could not read"
        assert "Config.CSRF" in finding_modules(Jason.decode!(stdout))
      end
    end
  end

  # The fixture app reports `Traversal.SendFile` in its controller too, so match
  # on the router specifically.
  defp router_finding?(report, module) do
    report
    |> findings_for(module)
    |> Enum.any?(&String.ends_with?(Map.fetch!(&1, "file"), "router.ex"))
  end
end
