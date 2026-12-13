# A bounded cross-product of spelling changes and changes in meaning.
# Exercise the production escript without loading scanner modules.
ExUnit.start()

defmodule Sobelow.FieldMatrixTest do
  use ExUnit.Case, async: false

  # SHA-256 of sorted file<TAB>id rows joined with LF, exported by 65303a5
  # on Elixir 1.20.5 / OTP 29. Older preview builds differed in map order.
  @draft_ids "f0651fdbab50aa98d74af1fb3726483db7f80fb42bda610c97527e779b5eefc5"

  @calls [
    {"Map.", ""},
    {"Keys.", "alias Map, as: Keys"},
    {"Elixir.Map.", ""},
    {"", "import Map, only: [fetch!: 2]"}
  ]
  @checks [
    {"SBLW019", 0, "File.read(v)"},
    {"SBLW021", 2, "send_file(conn, 200, v)"},
    {"SBLW029", 1, "html(conn, v)"},
    {"SBLW017", 1, "Ecto.Adapters.SQL.query(Repo, v, [])"}
  ]

  defp examples(key) do
    selected = ~s(%{#{key} => params["title"], :sibling => "fixed"})
    other = ~s(%{#{key} => "fixed", :sibling => params["title"]})

    [
      {selected, key, "high", "request_path"},
      {other, key, "low", "literal_argument"},
      {~s|Map.put(#{selected}, #{key}, "fixed")|, key, "low", "literal_argument"},
      {~s|Map.put(#{other}, #{key}, params["title"])|, key, "high", "request_path"},
      {~s(%{:sibling => params["title"]}), key, "medium", "unresolved"},
      {selected, "unknown_key()", "medium", "unresolved"}
    ]
  end

  defp generate(root) do
    File.mkdir!(Path.join(root, "lib"))

    File.write!(
      Path.join(root, "mix.exs"),
      "defmodule Fixture do\n  def project, do: [app: :fixture]\nend\n"
    )

    cases =
      for key <- [":token", ~s("token"), "7"],
          {owner, declaration} <- @calls,
          pipe <- [false, true],
          helper <- [false, true],
          {fields, lookup, confidence, basis} <- examples(key),
          {rule, argument, sink} <- @checks do
        expr = if pipe, do: "m |> #{owner}fetch!(#{lookup})", else: "#{owner}fetch!(m, #{lookup})"
        use_value = if helper, do: "project(m)", else: expr
        project = if helper, do: "defp project(m), do: #{expr}"

        source = """
        defmodule Sample.ExampleINDEXController do
          use ExampleWeb, :controller
          #{declaration}
          def show(conn, params) do
            m = #{fields}
            observe(conn, #{use_value})
          end
          #{project}
          defp observe(conn, v), do: #{sink}
        end
        """

        {source, {rule, argument, confidence, basis}}
      end

    for {{source, expected}, i} <- Enum.with_index(cases), into: %{} do
      file = "lib/example_#{i}_controller.ex"
      File.write!(Path.join(root, file), String.replace(source, "INDEX", Integer.to_string(i)))
      {file, expected}
    end
  end

  defp scan(executable, root, expected) do
    args = ~w(--engine next --private --no-config --no-router --strict --format json-v2 --root)
    {json, 0} = System.cmd(Path.expand(executable), args ++ [root])

    %{"status" => "complete", "diagnostics" => [], "suppressed" => [], "findings" => rows} =
      Jason.decode!(json)

    assert length(rows) == map_size(expected)
    by_file = Map.new(rows, &{&1["location"]["file"], &1})
    assert map_size(by_file) == length(rows)
    by_file
  end

  @tag timeout: 120_000
  test "field isolation and overwrites survive key, name, pipe, helper and rule changes" do
    [candidate | reference] = System.argv()

    root =
      Path.join(
        System.tmp_dir!(),
        "sobelow-fields-#{System.pid()}-#{System.unique_integer([:positive])}"
      )

    File.mkdir!(root)
    on_exit(fn -> File.rm_rf!(root) end)
    expected = generate(root)
    assert map_size(expected) == 1152
    current = scan(candidate, root, expected)
    ids = current |> Enum.map(fn {file, item} -> file <> "\t" <> item["id"] end) |> Enum.sort()
    digest = :crypto.hash(:sha256, Enum.join(ids, "\n")) |> Base.encode16(case: :lower)
    assert digest == @draft_ids

    for {file, answer} <- expected do
      item = Map.fetch!(current, file)
      evidence = item["evidence"]
      actual = {item["rule_id"], evidence["argument"], item["confidence"], evidence["basis"]}
      assert actual == answer, "#{file} expected #{inspect(answer)}, got #{inspect(actual)}"
      assert item["location"]["line"] == 9

      if evidence["basis"] == "request_path" do
        assert [path] = evidence["paths"]
        assert %{"file" => ^file, "line" => 4} = hd(path)
        assert Enum.any?(path, &String.contains?(&1["message"], "Map.fetch!/2"))
        assert Map.take(List.last(path), ~w(file line column)) == item["location"]
        assert List.last(path)["message"] =~ "argument #{evidence["argument"] + 1} here"
      else
        assert evidence["paths"] == []
      end
    end

    for draft <- reference, {file, prior} <- scan(draft, root, expected) do
      item = Map.fetch!(current, file)
      assert prior["evidence"]["basis"] == "unresolved"
      assert prior["confidence"] == "medium"
      assert item["fingerprints"] == prior["fingerprints"]
    end
  end
end
