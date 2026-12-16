"""Saved edits shared by review trials and timing comparisons."""

CASES = ("callers", "field", "missing", "blank", "partial", "suppressed")


def edit(root, case):
    helper = root / "lib/store.ex"
    if case == "missing":
        helper.unlink()
        return
    if case == "partial":
        helper.write_text("defmodule Quality.Store do\n")
        return
    if case == "suppressed":
        helper.write_text(helper.read_text().replace(
            "  def read(path)", '  # sobelow_skip ["Traversal.FileModule"]\n  def read(path)'
        ))
        return
    if case == "blank":
        helper.write_text("\n" + helper.read_text())
        return
    controller = root / "lib/page_controller.ex"
    source = controller.read_text()
    caller = 'Store.read(params["path"])'
    if case == "callers":
        source = source.replace(caller, 'Store.read("guide.txt")')
        source = source.replace('from_constant("guide.txt")', 'from_constant(params["path"])')
    else:
        source = source.replace(caller, 'Store.read(params["document"])')
    controller.write_text(source)
