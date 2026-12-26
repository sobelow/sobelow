defmodule SobelowTest.E2E.DecodeAtomsTest do
  use Sobelow.ScanCase, async: false

  test "resolves aliases and imports, grades confidence, and retains call locations" do
    temp_fixture_file("basic", "lib/basic_web/controllers/decode_controller.ex", """
    defmodule BasicWeb.DecodeController do
      use BasicWeb, :controller
      alias Jason, as: JSON
      import Poison, only: [decode!: 2]
      def create(conn, input) do
        JSON.decode(input, keys: :atoms)
        input |> decode!(keys: :atoms)
        YamlElixir.read_from_string(local_input(), atoms: true)
      end
    end
    """)

    temp_fixture_file("basic", "lib/decoder.ex", """
    defmodule Decoder do
      def decode(input), do: Jason.decode(input, keys: :atoms)
    end
    """)

    report = scan("basic")
    controller = "lib/basic_web/controllers/decode_controller.ex"

    assert graded_sites(report, "DOS.DecodeAtoms") == [
             {controller, 6, "high"},
             {controller, 7, "high"},
             {controller, 8, "medium"},
             {"lib/decoder.ex", 2, "low"}
           ]
  end

  test "does not flag unrelated imports or local decoder names" do
    temp_fixture_file("basic", "lib/decoder.ex", """
    defmodule Decoder do
      import Other, only: [decode!: 2]
      def run(input) do
        decode!(input, keys: :atoms)
        decode(input, keys: :atoms)
      end
      def decode(input, _opts), do: input
    end
    """)

    assert [] = scan("basic") |> findings_for("DOS.DecodeAtoms")
  end

  test "dynamic sigils and piped captures retain decoder locations and confidence" do
    temp_fixture_file("basic", "lib/basic_web/controllers/decode_controller.ex", ~S'''
    defmodule BasicWeb.DecodeController do
      use BasicWeb, :controller
      import Poison, only: [decode!: 2]

      def create(conn, key, inputs) do
        Jason.decode!(~s({"#{key}": 1}), keys: :atoms)
        Enum.map(inputs, &(&1 |> decode!(keys: :atoms)))
      end
    end
    ''')

    assert [
             %{"line" => 6, "variable" => "key", "confidence" => "high"},
             %{"line" => 7, "variable" => "&1", "confidence" => "medium"}
           ] =
             scan("basic")
             |> findings_for("DOS.DecodeAtoms")
             |> Enum.sort_by(& &1["line"])
  end

  test "supports ignore, per-function skips, and SARIF registration" do
    temp_fixture_file("basic", "lib/decoder.ex", """
    defmodule Decoder do
      def decode(input), do: Jason.decode(input, keys: :atoms)
      # sobelow_skip [\"DOS.DecodeAtoms\"]
      def skipped(input), do: Poison.decode!(input, keys: :atoms)
    end
    """)

    for {skip, expected} <- [{false, [2, 4]}, {true, [2]}] do
      report = scan("basic", skip: skip)

      assert graded_sites(report, "DOS.DecodeAtoms") ==
               Enum.map(expected, &{"lib/decoder.ex", &1, "low"})
    end

    assert [] = scan("basic", ignored: ["DOS.DecodeAtoms"]) |> findings_for("DOS.DecodeAtoms")
    {output, _} = scan_io("basic", format: "sarif")
    [run] = Jason.decode!(output)["runs"]
    results = Enum.filter(run["results"], &(&1["ruleId"] == "SBLW036"))
    assert length(results) == 2
  end
end
