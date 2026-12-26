defmodule Sobelow.NoRouterTest do
  @moduledoc """
  Coverage for scanning a project that has no Phoenix router.

  Sobelow warns when it cannot find a router, which is noise for a project that
  legitimately has none. `--no-router` (and the `:none` router value it is
  shorthand for) suppresses it.

  Both fixture layouts matter: a `web/` directory makes Sobelow treat a project
  as pre-Phoenix 1.3, which resolves the router through a different code path.
  """
  use Sobelow.ScanCase

  @warning "cannot find the router"

  defp warned?(fixture, opts) do
    {_stdout, stderr} = scan_io(fixture, opts)
    stderr =~ @warning
  end

  for fixture <- ["no_router", "no_router_legacy"] do
    describe "#{fixture}" do
      test "warns by default" do
        assert warned?(unquote(fixture), [])
      end

      test "--router :none suppresses the warning" do
        refute warned?(unquote(fixture), router: ":none")
      end

      # A `.sobelow-conf` holds a real atom rather than the string the CLI
      # produces. This used to raise from `Path.expand/1` on the `web/` layout.
      test "a :none atom from a config file suppresses the warning" do
        refute warned?(unquote(fixture), router: :none)
      end

      test "disabling router discovery still reports source findings" do
        fixture = unquote(fixture)

        path =
          temp_fixture_file(fixture, "lib/sample.ex", """
          defmodule Sample do
            def read(path), do: File.read(path)
          end
          """)

        {stdout, stderr} = scan_io(fixture, router: ":none")
        refute stderr =~ @warning

        assert [%{"file" => ^path, "line" => 2, "type" => "Traversal.FileModule: " <> _}] =
                 findings(Jason.decode!(stdout))
      end
    end
  end

  test "resolves an explicit router relative to the scan root" do
    temp_fixture_file("no_router", "lib/custom/router.ex", "defmodule Custom.Router do\nend\n")

    {_stdout, stderr} = scan_io("no_router", router: "lib/custom/router.ex")

    refute stderr =~ @warning
  end
end
