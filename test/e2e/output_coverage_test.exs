defmodule Sobelow.OutputCoverageTest do
  use Sobelow.ScanCase, async: false

  for format <- ["json", "txt", "compact", "flycheck", "quiet"] do
    test "configuration findings are retained in #{format} output" do
      temp_fixture_file("basic", "lib/basic_web/router.ex", """
      defmodule BasicWeb.Router do
        use BasicWeb, :router
        pipeline :browser do
          plug :accepts, ~w(html json)
          plug :fetch_session
          plug :put_secure_browser_headers
        end
        scope "/", BasicWeb do
          get "/page", PageController, :show
          post "/page", PageController, :show
        end
      end
      """)

      {report, stdout, _stderr} = scan_result("basic", format: unquote(format), verbose: true)
      displayed = Sobelow.Report.visible(report)
      assert Enum.any?(displayed, &(&1.rule == Sobelow.Config.CSP))
      assert Enum.any?(displayed, &(&1.rule == Sobelow.Config.CSRFRoute))

      case unquote(format) do
        "json" -> assert Jason.decode!(stdout)["total_findings"] == length(displayed)
        "quiet" -> assert stdout =~ "#{length(displayed)} findings found"
        _ -> assert stdout =~ "Config.CSP:"
      end
    end
  end
end
