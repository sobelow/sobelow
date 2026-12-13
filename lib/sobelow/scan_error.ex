defmodule Sobelow.ScanError do
  @moduledoc """
  An invalid request or input that prevents `Sobelow.scan/1` from starting
  the requested analysis. Inspect `message` for the reason.

  When only part of a project can be analyzed, the scan can still return
  `{:ok, report}`. Inspect the report's status, diagnostics and exit status.
  """

  defexception [:message]
  @type t :: %__MODULE__{message: String.t()}
end
