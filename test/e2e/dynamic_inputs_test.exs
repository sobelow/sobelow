defmodule Sobelow.DynamicInputsTest do
  use Sobelow.ScanCase, async: false

  test "a web helper returning quoted setup does not become a controller" do
    temp_fixture_file("no_router", "lib/builder.ex", """
    defmodule ExampleWeb do
      def controller do
        quote do
          use Phoenix.Controller
          import Ecto.Adapters.SQL
        end
      end
      def read(_conn, params), do: File.read(params["name"])
    end

    defmodule ExampleWeb.DirectController do
      use Phoenix.Controller, formats: [:html]
      def read(_conn, params), do: File.read(params["name"])
    end
    """)

    opts = [router: :none, only: ["Traversal.FileModule"]]

    assert Enum.sort(for f <- findings(scan("no_router", opts)), do: {f["line"], f["confidence"]}) ==
             [{8, "low"}, {13, "high"}]

    request = [root: fixture_path("no_router"), snapshot: true] ++ opts
    assert {:ok, fresh} = Sobelow.scan(request)
    assert {:ok, replay} = Sobelow.scan(Keyword.put(request, :snapshot, fresh.snapshot))
    assert fresh.findings == replay.findings
    assert [%{code_flows: []}, %{evidence: :request_path, code_flows: [_]}] = fresh.findings
  end

  test "a nested implementation owns its calls without duplicating its parent's results" do
    temp_fixture_file("no_router", "lib/install.ex", """
    defmodule Installer do
      def build do
        defimpl Sample, for: BitString do
          def read(path), do: File.read(path)
        end
      end
    end
    """)

    opts = [router: :none, only: ["Traversal.FileModule"]]
    assert [%{"line" => 4}] = findings(scan("no_router", opts))
    assert {:ok, report} = Sobelow.scan([root: fixture_path("no_router")] ++ opts)
    assert [%{fun_name: :read} = result] = report.findings

    for key <- [result.fingerprint, result.legacy_fingerprint] do
      temp_fixture_file("no_router", ".sobelow-skips", key <> "\n")
      assert [] == findings(scan("no_router", [skip: true] ++ opts))
    end
  end

  test "mixed files keep each implementation exactly once in both engines and honor inline skips" do
    temp_fixture_file("no_router", "lib/mixed.ex", """
    defmodule Outer do
      def read(p), do: File.read(p)
    end

    defprotocol Reader do
      def read(p)
    end

    defimpl Reader, for: BitString do
      # sobelow_skip ["Traversal.FileModule"]
      def read(p), do: File.read(p)
    end

    defimpl Reader, for: List do
      def read(p), do: File.read(p)
    end
    """)

    for skip <- [false, true] do
      opts = [router: :none, only: ["Traversal.FileModule"], skip: skip]
      legacy = scan("no_router", opts) |> findings_for("Traversal.FileModule")
      {:ok, report} = Sobelow.scan([root: fixture_path("no_router")] ++ opts)
      expected = if skip, do: [2, 15], else: [2, 11, 15]
      assert Enum.sort(Enum.map(legacy, & &1["line"])) == expected
      assert Enum.map(report.findings, & &1.vuln_line_no) == expected
      assert length(report.suppressed) == 3 - length(expected)
      assert report.status == :complete
    end
  end

  test "dynamic sigils and qualified or imported piped captures produce findings" do
    temp_fixture_file("basic", "lib/dynamic_inputs.ex", ~S'''
    defmodule DynamicInputs do
      import :os, only: [cmd: 1]
      def sigil(input), do: String.to_atom(~s(prefix_#{input}))
      def qualified(inputs), do: Enum.map(inputs, &(&1 |> :os.cmd()))
      def imported(inputs), do: Enum.map(inputs, &(&1 |> cmd()))
      def literal(), do: String.to_atom(~s(literal))
    end
    ''')

    report = scan("basic")
    assert [%{"line" => 3, "variable" => "input"}] = findings_for(report, "DOS.StringToAtom")

    assert [%{"line" => 4}, %{"line" => 5}] =
             report |> findings_for("CI.OS") |> Enum.sort_by(& &1["line"])

    temp_fixture_file("basic", ".sobelow-skips", "")
    scan_io("basic", mark_skip_all: true)
    skipped = scan("basic", skip: true)
    assert [] == findings_for(skipped, "DOS.StringToAtom")
    assert [] == findings_for(skipped, "CI.OS")
  end
end
