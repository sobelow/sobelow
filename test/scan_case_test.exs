defmodule Sobelow.ScanCaseTest do
  use Sobelow.ScanCase, async: false

  test "a failed read leaves the original fixture untouched" do
    fixture = fresh_basic_fixture()
    path = Path.join(fixture_path(fixture), "original")
    File.write!(path, "keep")
    File.chmod!(path, 0o200)

    on_exit(fn ->
      File.chmod!(path, 0o600)
      assert File.read!(path) == "keep"
    end)

    error = assert_raise File.Error, fn -> temp_fixture_file(fixture, "original", "edit") end
    assert error.reason == :eacces
    assert error.path == path
  end

  test "repeated edits restore the original bytes and remove only new files" do
    fixture = fresh_basic_fixture()
    original = Path.join(fixture_path(fixture), "original")
    added = Path.join(fixture_path(fixture), "nested/added")
    File.write!(original, <<0, 255>>)

    on_exit(fn ->
      assert File.read!(original) == <<0, 255>>
      assert File.read(added) == {:error, :enoent}
    end)

    for edit <- ["first", "second"] do
      assert temp_fixture_file(fixture, "original", edit) == original
      assert temp_fixture_file(fixture, "nested/added", edit) == added
      assert File.read!(original) == edit
      assert File.read!(added) == edit
    end
  end
end
