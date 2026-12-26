defmodule SobelowTest.E2E.ConsultTest do
  use Sobelow.ScanCase, async: false

  test "grades dynamic file selection and merges both path_consult arguments" do
    temp_fixture_file("basic", "lib/basic_web/controllers/consult_controller.ex", """
    defmodule BasicWeb.ConsultController do
      use BasicWeb, :controller
      def index(conn, %{"file" => file, "paths" => paths}) do
        :file.consult(file)
        paths |> :file.path_consult(file)
        :file.path_consult(paths, "settings.config")
        :file.consult(local_path())
        :file.path_consult(paths, "/etc/settings.config")
      end
    end
    """)

    temp_fixture_file("basic", "lib/term_reader.ex", """
    defmodule TermReader do
      def read(file), do: :file.consult(file)
    end
    """)

    report = scan("basic")
    controller = "lib/basic_web/controllers/consult_controller.ex"

    assert graded_sites(report, "DOS.Consult") == [
             {controller, 4, "medium"},
             {controller, 5, "medium"},
             {controller, 6, "medium"},
             {controller, 7, "low"},
             {"lib/term_reader.ex", 2, "low"}
           ]
  end

  test "supports category ignore, function skips, and SARIF registration" do
    temp_fixture_file("basic", "lib/term_reader.ex", """
    defmodule TermReader do
      def read(file), do: :file.consult(file)
      # sobelow_skip ["DOS.Consult"]
      def skipped(paths), do: :file.path_consult(paths, "settings.config")
    end
    """)

    for {skip, expected} <- [{false, [2, 4]}, {true, [2]}] do
      report = scan("basic", skip: skip)

      assert graded_sites(report, "DOS.Consult") ==
               Enum.map(expected, &{"lib/term_reader.ex", &1, "low"})
    end

    assert_rule_ignored("DOS.Consult", ["DOS.Consult", "DOS"])

    {output, _} = scan_io("basic", format: "sarif", skip: true)
    [run] = Jason.decode!(output)["runs"]
    assert Enum.count(run["results"], &(&1["ruleId"] == "SBLW037")) == 1
  end

  test "reports interpolated single-quoted charlists with parameter confidence" do
    temp_fixture_file("basic", "lib/basic_web/controllers/consult_controller.ex", ~S'''
    defmodule BasicWeb.ConsultController do
      use BasicWeb, :controller
      def index(conn, %{"file" => file}) do
        :file.consult('#{file}/settings.config')
        '#{file}/settings.config' |> :file.consult()
        :file.path_consult(['config'], '#{file}/settings.config')
        :file.path_consult(['#{file}/config'], 'settings.config')
        ['#{file}/config'] |> :file.path_consult('settings.config')
      end
    end
    ''')

    found = scan("basic") |> findings_for("DOS.Consult")
    assert Enum.sort(Enum.map(found, & &1["line"])) == [4, 5, 6, 7, 8]
    assert Enum.all?(found, &(&1["confidence"] == "medium"))
  end
end
