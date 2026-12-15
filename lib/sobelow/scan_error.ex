defmodule Sobelow.ScanError do
  @moduledoc """
  An invalid input, timeout or cancellation that prevents `Sobelow.scan/1`
  from returning a report. `reason` is `:invalid_request`, `:timeout_ms` or
  `:cancelled`. A timeout includes the requested milliseconds in `value`.

  When only part of a project can be analyzed, the scan can still return
  `{:ok, report}`. Inspect the report's status, diagnostics and exit status.
  """

  defexception [:message, :value, reason: :invalid_request, status: :failed, exit_status: 2]

  @type t :: %__MODULE__{
          message: String.t(),
          reason: :invalid_request | :timeout_ms | :cancelled,
          value: non_neg_integer() | nil,
          status: :failed,
          exit_status: 2
        }
end
