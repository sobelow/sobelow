defmodule Sobelow.SkipsFileTest do
  @moduledoc """
  Coverage for the `.sobelow-skips` file written by `--mark-skip-all`.

  The file is committed to a project's repository, so its layout is part of the
  user-facing contract: it must round-trip, it must not lose lines it did not
  write, and it must stay ordered so that regenerating it produces a small diff.
  """
  use Sobelow.ScanCase

  @skips ".sobelow-skips"

  defp skips_path(fixture), do: Path.join(fixture_path(fixture), @skips)

  defp skip_lines(fixture) do
    skips_path(fixture)
    |> File.read!()
    |> String.split("\n")
    |> Enum.reject(&(&1 == ""))
  end

  setup do
    {:ok, fixture: fresh_basic_fixture()}
  end

  defp mark_skips(fixture, opts \\ []) do
    scan_io(fixture, Keyword.merge([mark_skip_all: true], opts))
  end

  test "recorded skips suppress every finding on the next scan", %{fixture: fixture} do
    assert findings(scan(fixture)) != []

    mark_skips(fixture)

    assert findings(scan(fixture, skip: true)) == []
  end

  test "paths containing commas round-trip as bare fingerprints", %{fixture: fixture} do
    path =
      temp_fixture_file(fixture, "lib/notes,archive.ex", """
      defmodule Archive do
        def read(path), do: File.read(path)
      end
      """)

    assert Enum.any?(findings(scan(fixture)), &String.ends_with?(&1["file"], path))
    mark_skips(fixture)
    assert Enum.any?(skip_lines(fixture), &Regex.match?(~r/^[0-9A-F]+$/i, &1))
    assert findings(scan(fixture, skip: true)) == []
  end

  test "entries are written sorted", %{fixture: fixture} do
    mark_skips(fixture)

    lines = skip_lines(fixture)

    assert lines != []
    assert lines == Enum.sort_by(lines, & &1)
  end

  # Sorting the raw strings would order line 10 before line 2, so an edit that
  # renumbers findings would reshuffle the file rather than just update it.
  test "entries in one file are ordered by line number numerically", %{fixture: fixture} do
    contents =
      Enum.map_join(2..12, "\n", fn line ->
        ~s|  def action_#{line}(conn, %{"p" => p}), do: send_file(conn, 200, p)|
      end)

    temp_fixture_file(
      fixture,
      "lib/basic_web/controllers/many_controller.ex",
      "defmodule BasicWeb.ManyController do\n#{contents}\nend\n"
    )

    mark_skips(fixture)

    line_numbers =
      fixture
      |> skip_lines()
      |> Enum.filter(&String.contains?(&1, "many_controller.ex"))
      |> Enum.map(fn line ->
        [_type, location, _fingerprint] = String.split(line, ",")
        location |> String.split(":") |> List.last() |> String.to_integer()
      end)

    assert line_numbers == Enum.to_list(2..12)
  end

  describe "regenerating an existing file" do
    test "keeps the whole file sorted, not just the new entries", %{fixture: fixture} do
      mark_skips(fixture)

      # A finding whose type sorts before everything already recorded.
      temp_fixture_file(fixture, "lib/basic_web/controllers/ci_controller.ex", """
      defmodule BasicWeb.CIController do
        def run(conn, %{"cmd" => cmd}) do
          System.cmd(cmd, [])
          conn
        end
      end
      """)

      mark_skips(fixture)

      lines = skip_lines(fixture)

      assert Enum.any?(lines, &String.starts_with?(&1, "CI.System"))
      assert lines == Enum.sort_by(lines, & &1)
    end

    test "preserves comments at the top and legacy bare fingerprints at the end", %{
      fixture: fixture
    } do
      File.write!(skips_path(fixture), "# reviewed 2026-01-01\nDEADBEEF\n")

      mark_skips(fixture)

      lines = skip_lines(fixture)

      assert hd(lines) == "# reviewed 2026-01-01"
      assert List.last(lines) == "DEADBEEF"
    end

    test "does not duplicate entries when run twice with no new findings", %{fixture: fixture} do
      mark_skips(fixture)
      first = skip_lines(fixture)

      mark_skips(fixture)

      assert skip_lines(fixture) == first
    end
  end

  test "an unreadable existing skip file is never replaced with only new entries", %{
    fixture: fixture
  } do
    path = skips_path(fixture)
    File.write!(path, "# keep this review history\nDEADBEEF\n")
    File.chmod!(path, 0o200)
    on_exit(fn -> File.chmod(path, 0o600) end)
    assert_raise Sobelow.ScanError, ~r/Could not read/, fn -> mark_skips(fixture) end
    File.chmod!(path, 0o600)
    assert File.read!(path) == "# keep this review history\nDEADBEEF\n"
  end

  describe "--legacy-skips" do
    test "appends without rewriting what is already in the file", %{fixture: fixture} do
      File.write!(skips_path(fixture), "ZZZZZZZ\n")

      mark_skips(fixture, legacy_skips: true)

      lines = skip_lines(fixture)

      assert hd(lines) == "ZZZZZZZ", "existing content must not be reordered"
      assert length(lines) > 1
    end

    test "recorded skips still round-trip", %{fixture: fixture} do
      mark_skips(fixture, legacy_skips: true)

      assert findings(scan(fixture, skip: true)) == []
    end
  end
end
