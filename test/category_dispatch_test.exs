defmodule Sobelow.CategoryDispatchTest do
  use Sobelow.CoverageCase, async: false

  defmodule ExternalCategory do
    @submodules [Sobelow.CI.OS]
    use Sobelow.FindingType, :external
  end

  test "dispatch remains opt-in for external categories" do
    assert ExternalCategory.details() == [Sobelow.CI.OS.details()]
    refute function_exported?(ExternalCategory, :get_vulns, 3)
    refute function_exported?(ExternalCategory, :get_vulns, 4)
  end

  test "ordinary categories keep both arities and honor check exclusions" do
    fun = quoted("def read(input), do: File.read(input)")

    for category <- Sobelow.Registry.categories() -- [Sobelow.Config, Sobelow.Vuln, Sobelow.XSS] do
      assert category.finding_modules() == Sobelow.Registry.checks(category)
      assert function_exported?(category, :get_vulns, 3)
      assert :ok = category.get_vulns(fun, %{}, nil, category.finding_modules())
    end

    assert logged_findings() == []
  end

  test "legacy dispatch preserves registry order and distinct command and shell grades" do
    Application.put_env(:sobelow, :format, "flycheck")

    fun =
      quoted("""
      def run(input) do
        :os.cmd(input)
        local = input
        System.shell(local)
        local = other()
        System.cmd(local, [])
      end
      """)

    meta = %{filename: "commands.ex", controller?: true}
    output = capture_io(fn -> Sobelow.CI.get_vulns(fun, meta, nil) end)
    assert [cmd, shell, os] = String.split(output, "\n", trim: true)
    assert cmd =~ "commands.ex:6: CI.System"
    assert shell =~ "commands.ex:4: CI.System"
    assert os =~ "commands.ex:2: CI.OS"
    assert FindingLog.counts() == %{high: 2, medium: 1, low: 0}
    assert [{_, %{vuln_line_no: 6, vuln_variable: :local}, _}] = FindingLog.log().medium

    assert capture_io(fn -> Sobelow.CI.get_vulns(fun, meta, nil, [Sobelow.CI.System]) end) ==
             os <> "\n"
  end
end
