defmodule Sobelow.DynamicInputsTest do
  use Sobelow.ScanCase, async: false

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
