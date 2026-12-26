Code.require_file("../bench/scanner/support.exs", __DIR__)

defmodule Sobelow.BenchmarkTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.Benchmark

  @moduletag :tmp_dir
  @small [files: 1, endpoints: 1]

  test "a collision leaves the existing directory and its contents untouched", %{tmp_dir: root} do
    marker = Path.join(root, "keep")
    File.write!(marker, "existing data")

    error =
      assert_raise File.Error, fn ->
        Benchmark.with_fixture(root, "mixed", @small, fn _ -> flunk("used existing root") end)
      end

    assert error.reason == :eexist
    assert File.ls!(root) == ["keep"]
    assert File.read!(marker) == "existing data"
  end

  test "a failed run removes its own fixture", %{tmp_dir: tmp} do
    root = Path.join(tmp, "new")

    assert_raise RuntimeError, "failed run", fn ->
      Benchmark.with_fixture(root, "mixed", @small, fn _ ->
        assert File.regular?(Path.join(root, "mix.exs"))
        raise "failed run"
      end)
    end

    refute File.exists?(root)
  end

  test "dimensions include every generated function", %{tmp_dir: tmp} do
    root = Path.join(tmp, "fixture")

    for {profile, count} <- [{"mixed", 10}, {"phoenix", 7}, {"heex", 3}] do
      Benchmark.with_fixture(root, profile, @small, fn dimensions ->
        assert dimensions.functions_per_file == count

        files = Path.wildcard(Path.join(root, "lib/**/*.ex"))
        assert length(files) == dimensions.source_files

        for path <- files do
          assert length(Regex.scan(~r/^\s*def /m, File.read!(path))) == count
        end
      end)

      refute File.exists?(root)
    end
  end

  test "medians preserve odd samples and average the middle pair for even samples" do
    assert Benchmark.median([11]) === 11
    assert Benchmark.median([5, 2]) == 3.5
    assert Benchmark.median([5, 2, 1]) === 2
    assert Benchmark.median([1.0, 8.5, 2.0, 12.0]) == 5.25
  end

  test "legacy references omit evidence and fresh references verify reuse", %{tmp_dir: tmp} do
    path = Path.join(tmp, "reference.json")

    for {engine, replay} <- [{"legacy", "legacy"}, {"next", "reuse"}] do
      result = run(tmp, engine, ["--save-reference", path, "--memory"])
      assert result["median_ms"] == (result["min_ms"] + result["max_ms"]) / 2
      assert result["sampled_memory"]["peak_vm_bytes"] > 0
      reference = path |> File.read!() |> Jason.decode!()
      assert Map.has_key?(reference, "evidence") == (engine == "next")
      assert run(tmp, replay, ["--reference", path])["signature"] == result["signature"]
    end
  end

  test "a supplied reference must compare runtime, contracts and any evidence", %{tmp_dir: tmp} do
    path = Path.join(tmp, "reference.json")
    run(tmp, "next", ["--save-reference", path])
    valid = path |> File.read!() |> Jason.decode!()

    for invalid <- [
          nil,
          false,
          %{},
          %{valid | "runtime" => %{}},
          %{valid | "contracts" => false},
          %{valid | "contracts" => %{}},
          %{valid | "evidence" => nil},
          %{valid | "evidence" => false},
          %{valid | "evidence" => %{}},
          %{valid | "evidence" => %{"mixed/quiet" => "wrong"}}
        ] do
      File.write!(path, Jason.encode!(invalid))
      assert_raise RuntimeError, fn -> run(tmp, "reuse", ["--reference", path]) end
    end
  end

  defp run(tmp, engine, opts) do
    out = Path.join(tmp, "result.json")
    args = ~w(--files 1 --endpoints 1 --runs 2 --engine) ++ [engine, "--out", out]
    :ok = Benchmark.run(args ++ opts)
    %{"results" => [result]} = out |> File.read!() |> Jason.decode!()
    result
  end
end
