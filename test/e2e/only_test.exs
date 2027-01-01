defmodule Sobelow.OnlyTest do
  @moduledoc """
  Coverage for `--only`, which runs a chosen set of checks or categories.

  It is implemented by ignoring every module it does not select, so these
  cases pin both the category-level and the check-level filtering.
  """
  use Sobelow.ScanCase

  test "a single check runs alone" do
    assert finding_modules(scan("basic", only: ["XSS.Raw"])) == ["XSS.Raw"]
  end

  test "a category runs all of its checks" do
    assert finding_modules(scan("basic", only: ["Traversal"])) == [
             "Traversal.FileModule",
             "Traversal.SendFile"
           ]
  end

  test "checks and categories combine" do
    assert finding_modules(scan("basic", only: ["SQL", "Config.Secrets"])) == [
             "Config.Secrets",
             "SQL.Query"
           ]
  end

  test "--ignore still applies on top" do
    report = scan("basic", only: ["Traversal"], ignored: ["Traversal.SendFile"])

    assert finding_modules(report) == ["Traversal.FileModule"]
  end

  test "a selected check keeps its parent category" do
    assert %{categories: [Sobelow.XSS], rules: [Sobelow.XSS.Raw]} =
             Sobelow.Registry.selection(["XSS.Raw"], [])
  end

  test "every rule is selected by default" do
    assert Sobelow.Registry.selection([], []).rules == Sobelow.finding_modules()
  end
end
