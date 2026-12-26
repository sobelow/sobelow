defmodule Sobelow.ConfigSecretsTest do
  use Sobelow.ScanCase, async: false

  alias Sobelow.{Config, Parse, Report}

  @options [only: ["Config.Secrets"]]

  test "equal values keep separate sites, skip fingerprints and review identities" do
    root = fixture_path("no_router")

    path =
      temp_fixture_file("no_router", "config/prod.exs", """
      config :no_router,
        password: "FIRST_EXAMPLE",
        signing_secret: "SECOND_EXAMPLE"
      """)

    assert {:ok, %{findings: [first, second]}} = Sobelow.scan([root: root] ++ @options)

    File.write!(path, """
    config :no_router,
      password: "SHARED_EXAMPLE",
      signing_secret: "SHARED_EXAMPLE"
    """)

    assert {:ok, report} = Sobelow.scan([root: root] ++ @options)
    assert report.findings == [first, second]
    assert first.fingerprint != second.fingerprint
    assert first.legacy_fingerprint != second.legacy_fingerprint
    assert first.semantic_id != second.semantic_id
    refute inspect(report.findings) =~ "SHARED_EXAMPLE"

    for format <- ~w(txt json json-v2 sarif) do
      refute Report.render(report, format, verbose: true) =~ "SHARED_EXAMPLE"
    end

    for {hash, reason} <- [
          {first.fingerprint, :fingerprint},
          {first.legacy_fingerprint, :legacy_fingerprint}
        ] do
      temp_fixture_file("no_router", ".sobelow-skips", hash <> "\n")
      opts = [root: root, skip: true, exit: :low] ++ @options
      assert {:ok, skipped} = Sobelow.scan(opts)
      assert [%{reason: ^reason, finding: %{semantic_id: id}}] = skipped.suppressed
      assert id == first.semantic_id
      assert skipped.findings == [second]
      assert skipped.exit_status == 1

      assert [%{"line" => 3, "key" => "signing_secret"}] =
               scan("no_router", [skip: true] ++ @options) |> findings()
    end
  end

  test "a key matching both patterns reports once per actual occurrence" do
    temp_fixture_file("no_router", "config/prod.exs", """
    config :no_router, db_password_secret: "ONE"
    config :no_router, db_password_secret: "TWO"
    """)

    assert {:ok, %{findings: [a, b]}} =
             Sobelow.scan([root: fixture_path("no_router")] ++ @options)

    assert a.semantic_id != b.semantic_id
    assert [1, 2] == Enum.map([a, b], & &1.vuln_line_no)

    assert [%{"line" => 1}, %{"line" => 2}] =
             scan("no_router", @options) |> findings() |> Enum.sort_by(& &1["line"])
  end

  test "literal positions follow the option even after unrelated, repeated and nested values" do
    path =
      temp_fixture_file("no_router", "config/prod.exs", ~S"""
      config :no_router,
        label: "SHARED",
        nested: [password: "SHARED"],
        password: System.get_env("SHARED"),
        password: "${PLACEHOLDER}",
        password: "SHARED",
        password: "DIFFERENT",
        secret_key_base: "SHARED"
      """)

    root = fixture_path("no_router")
    assert {:ok, report} = Sobelow.scan([root: root, snapshot: true] ++ @options)

    assert Enum.map(report.findings, &{&1.attributes.key, &1.vuln_line_no, &1.vuln_col_no}) ==
             [{:password, 6, 13}, {:password, 7, 13}, {:secret_key_base, 8, 20}]

    assert {:ok, reused} = Sobelow.scan([root: root, snapshot: report.snapshot] ++ @options)
    assert reused.findings == report.findings
    assert Parse.ast(path) == Code.string_to_quoted!(File.read!(path), columns: true)
    assert Parse.Source.literals(path)["SHARED"] == [{2, 10}, {3, 22}, {4, 28}, {6, 13}, {8, 20}]

    assert [6, 7, 8] ==
             scan("no_router", @options) |> findings() |> Enum.map(& &1["line"]) |> Enum.sort()
  end

  test "same-line calls keep independent columns and escaped values keep the config line" do
    source = ~S"""
    config :app,
      password: "\u0078"
    config :app, password: "x"; config :app, password: "x"
    """

    temp_fixture_file("no_router", "config/prod.exs", source)
    assert {:ok, report} = Sobelow.scan([root: fixture_path("no_router")] ++ @options)

    assert Enum.map(report.findings, &{&1.vuln_line_no, &1.vuln_col_no}) ==
             [{1, 0}, {3, 24}, {3, 52}]

    {ast, positions} =
      Parse.Literals.index(source, fn encoder ->
        Code.string_to_quoted!(source, columns: true, literal_encoder: encoder)
      end)

    assert ast == Code.string_to_quoted!(source, columns: true)
    assert positions == %{"x" => [{3, 24}, {3, 52}]}
  end

  test "public lookups keep their order, nil policy and unmatched keyword lists" do
    path =
      temp_fixture_file("no_router", "config/config.exs", """
      config :no_router, flag: false, password: "ONE", password: "TWO"
      config :no_router, flag: nil, secret_key_base: "IGNORED"
      config :no_router, flag: true, signing_secret: "THREE"
      config :no_router, [:invalid]
      """)

    assert [{_, :flag, true}, {_, :flag, false}] = Config.get_configs(:flag, path)

    assert [{_, []}, {_, []}, {_, [password: "ONE", password: "TWO"]}] =
             Config.get_fuzzy_configs("password", path)

    assert [{_, [signing_secret: "THREE"]}, {_, []}, {_, []}] =
             Config.get_fuzzy_configs("secret", path)

    assert ["password", "password", "signing_secret"] ==
             scan("no_router", @options) |> findings() |> Enum.map(& &1["key"]) |> Enum.sort()
  end
end
