defmodule SobelowTest.MixTaskTest do
  @moduledoc """
  Covers option parsing in `Mix.Tasks.Sobelow`.

  The parse helper uses `--engine legacy --version` to observe the shared
  option parser through the fallback's environment. CutoverTest checks the
  default without global state.
  """

  # The legacy parser publishes settings such as :strict to the application
  # environment. Restore them even when an assertion or a CLI action fails.
  use Sobelow.ScanCase, async: false

  import ExUnit.CaptureIO

  @conf_fixture "test/fixtures/conf/with_config"

  @env_keys [
    :details,
    :exit_on,
    :format,
    :ignored,
    :ignored_files,
    :include_mix_tasks,
    :include_scripts,
    :legacy_skips,
    :only,
    :out,
    :private,
    :root,
    :router,
    :skip,
    :strict,
    :summary,
    :threshold,
    :verbose
  ]

  defp parse(argv) do
    # Inspect the legacy environment after the common CLI parser has run.
    capture_io(fn ->
      Mix.Tasks.Sobelow.run(argv ++ ["--engine", "legacy", "--version", "--private"])
    end)

    Map.new(@env_keys, &{&1, Application.get_env(:sobelow, &1)})
  end

  describe "--no-router" do
    test "is normalised to a :none router, so it round-trips through --save-config" do
      assert parse(["--no-router"]).router == :none
    end

    test "leaves the router unset when absent" do
      assert parse([]).router == nil
    end

    test "does not disturb an explicit router path" do
      assert parse(["--router", "lib/my_web/router.ex"]).router == "lib/my_web/router.ex"
    end

    test "takes precedence over an explicit router path" do
      assert parse(["--router", "lib/my_web/router.ex", "--no-router"]).router == :none
    end
  end

  describe "--legacy-skips" do
    test "defaults to off, so the skips file is rewritten sorted" do
      assert parse([]).legacy_skips == false
    end

    test "is enabled by the flag" do
      assert parse(["--legacy-skips"]).legacy_skips == true
    end
  end

  describe "defaults" do
    test "uses txt format, low threshold, and no exit status" do
      env = parse([])

      assert env.format == "txt"
      assert env.threshold == :low
      assert env.exit_on == false
      assert env.ignored == []
      assert env.ignored_files == []
      assert env.verbose == false
      assert env.skip == false
    end
  end

  describe "--ignore" do
    test "splits a comma-separated list" do
      assert parse(["-i", "XSS.Raw,Traversal"]).ignored == ["XSS.Raw", "Traversal"]
    end

    test "accepts a single module" do
      assert parse(["--ignore", "Config.CSRF"]).ignored == ["Config.CSRF"]
    end
  end

  describe "--only" do
    test "defaults to an empty list" do
      assert parse([]).only == []
    end

    test "splits a comma-separated list" do
      assert parse(["--only", "XSS.Raw,SQL"]).only == ["XSS.Raw", "SQL"]
    end

    test "rejects an unknown module rather than scanning nothing" do
      assert_raise Mix.Error, ~r/Invalid --only module: Nope/, fn ->
        parse(["--only", "XSS.Raw,Nope"])
      end
    end

    @tag :tmp_dir
    test "is read from .sobelow-conf, with the CLI taking precedence", %{tmp_dir: tmp_dir} do
      File.write!(Path.join(tmp_dir, ".sobelow-conf"), ~s([only: ["SQL"]]))

      assert parse(["--root", tmp_dir]).only == ["SQL"]
      assert parse(["--root", tmp_dir, "--only", "XSS"]).only == ["XSS"]
    end

    @tag :tmp_dir
    test "round-trips through --save-config", %{tmp_dir: tmp_dir} do
      capture_io(fn ->
        Mix.Tasks.Sobelow.run([
          "--root",
          tmp_dir,
          "--private",
          "--version",
          "--only",
          "XSS.Raw",
          "--save-config"
        ])
      end)

      {:ok, conf} = Mix.Tasks.Sobelow.read_config_file(Path.join(tmp_dir, ".sobelow-conf"))

      assert conf[:only] == ["XSS.Raw"]
    end
  end

  describe "--ignore-files" do
    test "expands each path relative to the root" do
      env = parse(["--root", @conf_fixture, "--ignore-files", "config/prod.exs,lib/a.ex"])

      assert env.ignored_files == [
               Path.expand("config/prod.exs", @conf_fixture),
               Path.expand("lib/a.ex", @conf_fixture)
             ]
    end

    test "ignores empty entries" do
      assert parse(["--ignore-files", ""]).ignored_files == []
    end
  end

  test "extra scan paths are opt-in" do
    assert parse([]).include_mix_tasks == false
    assert parse([]).include_scripts == false
    assert parse(["--include-mix-tasks", "--include-scripts"]).include_mix_tasks == true
    assert parse(["--include-mix-tasks", "--include-scripts"]).include_scripts == true
  end

  @tag :tmp_dir
  test "config lists preserve literal commas and a disabled exit still allows a threshold",
       %{tmp_dir: root} do
    for exit <- [nil, false] do
      File.write!(
        Path.join(root, ".sobelow-conf"),
        inspect(exit: exit, threshold: :medium, ignore_files: ["lib/a,b.ex"], only: ["SQL"])
      )

      env = parse(["--root", root, "--ignore", ",,XSS.Raw,"])
      assert env.exit_on == false
      assert env.threshold == :medium
      assert env.ignored_files == [Path.expand("lib/a,b.ex", root)]
      assert env.only == ["SQL"]
      assert env.ignored == ["XSS.Raw"]
    end
  end

  describe "--exit" do
    test "bare --exit defaults to low" do
      assert parse(["--exit"]).exit_on == :low
    end

    test "accepts an explicit threshold, case-insensitively" do
      assert parse(["--exit", "Medium"]).exit_on == :medium
      assert parse(["--exit", "HIGH"]).exit_on == :high
    end

    test "rejects an unrecognised value" do
      assert_raise Mix.Error, ~r/--exit/, fn -> parse(["--exit", "nonsense"]) end
    end
  end

  describe "--threshold" do
    test "is case-insensitive" do
      assert parse(["--threshold", "HIGH"]).threshold == :high
      assert parse(["--threshold", "medium"]).threshold == :medium
      assert_raise Mix.Error, ~r/--threshold/, fn -> parse(["--threshold", "nonsense"]) end
    end
  end

  describe "--format" do
    test "is downcased" do
      assert parse(["-f", "JSON"]).format == "json"
    end

    test "accepts GitHub annotations, including mixed case" do
      assert parse(["--format", "github"]).format == "github"
      assert parse(["-f", "GitHub"]).format == "github"
    end

    @tag :tmp_dir
    test "accepts GitHub annotations from the configuration file", %{tmp_dir: tmp_dir} do
      File.write!(Path.join(tmp_dir, ".sobelow-conf"), ~s([format: "github"]))
      assert parse(["--root", tmp_dir]).format == "github"
    end

    test "the shorthand flags win over --format" do
      assert parse(["--quiet", "-f", "txt"]).format == "quiet"
      assert parse(["--compact", "-f", "txt"]).format == "compact"
      assert parse(["--flycheck", "-f", "txt"]).format == "flycheck"
    end

    test "rejects an unknown format" do
      assert_raise Mix.Error, ~r/--format/, fn -> parse(["--format", "jsson"]) end
    end
  end

  test "an empty root is rejected before resolving project files" do
    assert_raise Mix.Error, ~r/nonempty --root/, fn ->
      Mix.Tasks.Sobelow.run(["--root", "", "--version"])
    end
  end

  test "rejects unknown command-line options" do
    assert_raise Mix.Error, ~r/--frobnicate/, fn -> parse(["--frobnicate"]) end
  end

  @tag :tmp_dir
  test "a missing project root fails the scan", %{tmp_dir: tmp_dir} do
    assert_raise Mix.Error, ~r/Phoenix application/, fn ->
      capture_io(:stderr, fn ->
        Mix.Tasks.Sobelow.run(["--engine", "legacy", "--private", "--root", tmp_dir])
      end)
    end
  end

  @tag :tmp_dir
  test "a project with no scannable source files fails the scan", %{tmp_dir: tmp_dir} do
    File.write!(Path.join(tmp_dir, "mix.exs"), """
    defmodule Empty.Mixfile do
      def project, do: [app: :empty]
    end
    """)

    assert_raise Mix.Error, ~r/No source files/, fn ->
      capture_io(:stderr, fn ->
        Mix.Tasks.Sobelow.run([
          "--engine",
          "legacy",
          "--private",
          "--root",
          tmp_dir,
          "--no-router"
        ])
      end)
    end
  end

  @tag :tmp_dir
  test "malformed config values cannot reach path expansion or select actions", %{tmp_dir: dir} do
    path = Path.join(dir, ".sobelow-conf")

    for invalid <- [
          "ignore_files: [:bad]",
          "only: false",
          "ignore: 1",
          "skip: run()",
          "router: 123",
          "out: []"
        ] do
      File.write!(path, "[" <> invalid <> "]")

      assert_raise Mix.Error, ~r/Invalid value/, fn ->
        Mix.Tasks.Sobelow.run(["--root", dir, "--version"])
      end
    end
  end

  describe "--out" do
    test "coerces a non-machine-readable format to json" do
      assert parse(["--out", "findings.txt"]).format == "json"
    end

    test "leaves machine-readable formats alone" do
      assert parse(["--out", "findings.sarif", "-f", "sarif"]).format == "sarif"
      assert parse(["--out", "findings.log", "-f", "github"]).format == "github"
      assert parse(["--out", "findings.json", "-f", "json"]).format == "json"
      assert parse(["--out", "findings.txt", "--quiet"]).format == "quiet"
    end
  end

  describe ".sobelow-conf" do
    test "is picked up automatically" do
      env = parse(["--root", @conf_fixture])

      assert env.format == "compact"
      assert env.exit_on == :medium
      assert env.threshold == :medium
      assert env.ignored == ["XSS.Raw"]
      assert env.verbose == true
    end

    test "CLI switches take precedence over the file" do
      env = parse(["--root", @conf_fixture, "-f", "json", "--threshold", "high"])

      assert env.format == "json"
      assert env.threshold == :high
      # Untouched by the CLI, so the file's value survives.
      assert env.exit_on == :medium
    end

    test "--no-config ignores the file entirely" do
      env = parse(["--root", @conf_fixture, "--no-config"])

      assert env.format == "txt"
      assert env.threshold == :low
      assert env.exit_on == false
      assert env.ignored == []
    end

    # The original symptom was the task aborting outright, so cover the whole
    # option-parsing path and not just `read_config_file/1`. An empty file must
    # leave the defaults intact rather than halt.
    @tag :tmp_dir
    test "an empty file leaves the defaults intact", %{tmp_dir: tmp_dir} do
      File.write!(Path.join(tmp_dir, ".sobelow-conf"), "")

      env = parse(["--root", tmp_dir])

      assert env.format == "txt"
      assert env.threshold == :low
      assert env.exit_on == false
      assert env.ignored == []
    end
  end

  # `.sobelow-conf` is read automatically and lives in version control, so a key
  # that ends the run before a scan happens turns a committed file into a
  # silently disabled scanner. `version: true` was the one that got there by
  # accident: `--save-config` wrote it into every file it generated, and
  # `mix sobelow --version --save-config` therefore produced a file that made
  # every later run print the version and exit 0.
  describe "command-line actions in .sobelow-conf" do
    @describetag :tmp_dir

    defp conf(tmp_dir, contents) do
      path = Path.join(tmp_dir, ".sobelow-conf")
      File.write!(path, contents)
      path
    end

    for key <- [:version, :all_details, :save_config] do
      test "#{key} is dropped", %{tmp_dir: tmp_dir} do
        path = conf(tmp_dir, "[#{unquote(key)}: true, verbose: true]")

        capture_io(:stderr, fn ->
          assert Mix.Tasks.Sobelow.config_settings(path) == [verbose: true]
        end)
      end
    end

    test "details is dropped even though its value is a string", %{tmp_dir: tmp_dir} do
      path = conf(tmp_dir, ~s([details: "Config.CSRF", verbose: true]))

      capture_io(:stderr, fn ->
        assert Mix.Tasks.Sobelow.config_settings(path) == [verbose: true]
      end)
    end

    test "warn naming the file and the flag to use instead", %{tmp_dir: tmp_dir} do
      path = conf(tmp_dir, ~s([version: true]))

      stderr = capture_io(:stderr, fn -> Mix.Tasks.Sobelow.config_settings(path) end)

      assert stderr =~ "Ignoring `version` in #{path}"
      assert stderr =~ "--version"
    end

    test "warn about save_config using its command-line spelling", %{tmp_dir: tmp_dir} do
      path = conf(tmp_dir, ~s([save_config: true]))

      stderr = capture_io(:stderr, fn -> Mix.Tasks.Sobelow.config_settings(path) end)

      assert stderr =~ "--save-config"
      refute stderr =~ "--save_config"
    end

    # Every release up to v0.14.1 wrote `version: false` into the file that
    # `--save-config` generated. Warning about a value that would not have done
    # anything would fire for a great many projects with nothing wrong.
    test "are dropped in silence when the value would not have done anything", %{tmp_dir: tmp_dir} do
      path = conf(tmp_dir, ~s([verbose: true, version: false]))

      stderr =
        capture_io(:stderr, fn ->
          assert Mix.Tasks.Sobelow.config_settings(path) == [verbose: true]
        end)

      assert stderr == ""
    end

    # The cases above call `config_settings/1` directly, which leaves the wiring
    # untested. `--all-details` terminates the task's `cond` before the `version`
    # branch, so the env is observable without running a scan: had the file been
    # honoured, `:version` would be `true` here and every run in the project
    # would print the version and exit 0.
    test "are not reachable through the task itself", %{tmp_dir: tmp_dir} do
      conf(tmp_dir, ~s([version: true]))

      capture_io(:stderr, fn ->
        capture_io(fn ->
          Mix.Tasks.Sobelow.run([
            "--engine",
            "legacy",
            "--root",
            tmp_dir,
            "--private",
            "--all-details"
          ])
        end)
      end)

      assert Application.get_env(:sobelow, :version) == false
    end

    test "leave genuine settings untouched", %{tmp_dir: tmp_dir} do
      path =
        conf(tmp_dir, ~s([exit: :medium, format: "json", ignore: ["XSS.Raw"], verbose: true]))

      assert Mix.Tasks.Sobelow.config_settings(path) ==
               [exit: :medium, format: "json", ignore: ["XSS.Raw"], verbose: true]
    end
  end

  describe "--save-config" do
    @describetag :tmp_dir

    test "does not persist a command-line action into the file", %{tmp_dir: tmp_dir} do
      capture_io(fn ->
        Mix.Tasks.Sobelow.run(["--root", tmp_dir, "--private", "--version", "--save-config"])
      end)

      {:ok, conf} = Mix.Tasks.Sobelow.read_config_file(Path.join(tmp_dir, ".sobelow-conf"))

      refute Keyword.has_key?(conf, :version)
      assert Keyword.has_key?(conf, :verbose)
    end
  end

  @tag :tmp_dir
  test "CLI aliases override file settings within their option groups", %{tmp_dir: dir} do
    File.write!(
      Path.join(dir, ".sobelow-conf"),
      "[quiet: true, no_router: true, with_code: true]"
    )

    env = parse(["--root", dir, "--format", "json", "--router", "custom.ex", "--no-verbose"])
    assert env.format == "json"
    assert env.router == "custom.ex"
    refute env.verbose
  end

  @tag :tmp_dir
  test "skip actions in the config do not clear or replace the baseline", %{tmp_dir: dir} do
    config = Path.join(dir, ".sobelow-conf")
    skips = Path.join(dir, ".sobelow-skips")
    File.write!(config, "[clear_skip: true, mark_skip_all: true, strict: true]")
    File.write!(skips, "keep\n")

    stderr = capture_io(:stderr, fn -> assert parse(["--root", dir]).strict end)
    assert stderr =~ "--clear-skip"
    assert stderr =~ "--mark-skip-all"
    refute Application.get_env(:sobelow, :clear_skip)
    refute Application.get_env(:sobelow, :mark_skip_all)
    assert File.read!(skips) == "keep\n"
  end

  @tag :tmp_dir
  test "a stale save confirmation cannot overwrite a changed config", %{tmp_dir: dir} do
    path = Path.join(dir, ".sobelow-conf")
    File.write!(path, "[private: true]")
    snapshot = File.read(path)
    File.write!(path, "[summary: true]")
    parse([])

    capture_io("y\n", fn ->
      assert_raise Sobelow.ScanError, ~r/changed while preparing the save/, fn ->
        Sobelow.save_config(path, snapshot)
      end
    end)

    assert File.read!(path) == "[summary: true]"
    refute File.exists?(path <> ".sobelow-lock")
  end

  @tag :tmp_dir
  test "negated actions do not preempt version output", %{tmp_dir: dir} do
    assert capture_io(fn ->
             Mix.Tasks.Sobelow.run([
               "--root",
               dir,
               "--no-save-config",
               "--no-all-details",
               "--version"
             ])
           end) == "#{Application.spec(:sobelow, :vsn)}\n"

    refute File.exists?(Path.join(dir, ".sobelow-conf"))
  end

  describe "read_config_file/1" do
    @describetag :tmp_dir

    test "returns the parsed keyword list", %{tmp_dir: tmp_dir} do
      path = Path.join(tmp_dir, ".sobelow-conf")
      File.write!(path, ~s([exit: :low, ignore: ["XSS.Raw"]]))

      assert Mix.Tasks.Sobelow.read_config_file(path) == {:ok, [exit: :low, ignore: ["XSS.Raw"]]}
    end

    test "reports an actionable error for unparseable contents", %{tmp_dir: tmp_dir} do
      path = Path.join(tmp_dir, ".sobelow-conf")
      File.write!(path, "not valid [[[")

      assert {:error, message} = Mix.Tasks.Sobelow.read_config_file(path)
      assert message =~ "Could not read #{path}"
      assert message =~ "must contain a single keyword list"
      assert message =~ "--no-config"
    end

    test "returns a configuration error for invalid UTF-8", %{tmp_dir: dir} do
      path = Path.join(dir, ".sobelow-conf")
      File.write!(path, <<254>> <> "PRIVATE_SETTING")
      assert {:error, message} = Mix.Tasks.Sobelow.read_config_file(path)
      assert message =~ "--no-config"
      refute message =~ "PRIVATE_SETTING"
    end

    test "rejects a parseable term that is not a keyword list", %{tmp_dir: tmp_dir} do
      path = Path.join(tmp_dir, ".sobelow-conf")
      File.write!(path, ~s(%{format: "json"}))

      assert {:error, _message} = Mix.Tasks.Sobelow.read_config_file(path)
    end

    test "reports an error for a missing file", %{tmp_dir: tmp_dir} do
      assert {:error, _message} =
               Mix.Tasks.Sobelow.read_config_file(Path.join(tmp_dir, "nope"))
    end

    # A file that asks for nothing is not a misconfiguration. `.sobelow-conf` is
    # read automatically, so treating these as fatal broke scans over a file that
    # a `touch` or a truncated write was enough to produce.
    test "treats an empty file as no options", %{tmp_dir: tmp_dir} do
      path = Path.join(tmp_dir, ".sobelow-conf")
      File.write!(path, "")

      assert Mix.Tasks.Sobelow.read_config_file(path) == {:ok, []}
    end

    test "treats a whitespace-only file as no options", %{tmp_dir: tmp_dir} do
      path = Path.join(tmp_dir, ".sobelow-conf")
      File.write!(path, "\n\n   \n")

      assert Mix.Tasks.Sobelow.read_config_file(path) == {:ok, []}
    end

    test "treats a comment-only file as no options", %{tmp_dir: tmp_dir} do
      path = Path.join(tmp_dir, ".sobelow-conf")
      File.write!(path, "# no options yet\n")

      assert Mix.Tasks.Sobelow.read_config_file(path) == {:ok, []}
    end

    # Empty is tolerated, but anything we cannot interpret must still fail loudly
    # rather than let a scan run with settings the user believed were applied.
    test "still rejects a parseable term that is merely falsy", %{tmp_dir: tmp_dir} do
      path = Path.join(tmp_dir, ".sobelow-conf")
      File.write!(path, "nil")

      assert {:error, _message} = Mix.Tasks.Sobelow.read_config_file(path)
    end

    test "still rejects a non-keyword list", %{tmp_dir: tmp_dir} do
      path = Path.join(tmp_dir, ".sobelow-conf")
      File.write!(path, ~s(["XSS.Raw"]))

      assert {:error, _message} = Mix.Tasks.Sobelow.read_config_file(path)
    end
  end

  test "summary defaults off and accepts the CLI flag" do
    assert parse([]).summary == false
    assert parse(["--summary"]).summary == true
  end

  @tag :tmp_dir
  test "a failed config replacement leaves the saved configuration intact", %{tmp_dir: dir} do
    path = Path.join(dir, ".sobelow-conf")
    File.write!(path, "[private: true]")
    File.chmod!(path, 0o400)

    capture_io("y\n", fn ->
      assert_raise Mix.Error, ~r/Could not write/, fn ->
        Mix.Tasks.Sobelow.run(["--root", dir, "--save-config"])
      end
    end)

    assert File.read!(path) == "[private: true]"
  end
end
