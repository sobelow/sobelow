defmodule Sobelow.Scan.Packed do
  @moduledoc false

  # Messages and ETS flatten shared subtrees. Large binaries can travel by
  # reference, including the repeated call keys and imports in lexical scopes.
  # Only unpack terms produced here, never bytes from a source file or disk.
  @derive {Inspect, only: []}
  defstruct [:data]
  @type t :: %__MODULE__{data: binary()}

  # A zlib stream per small definition costs more than it saves.
  @compression_threshold 2048

  @doc "Pack a scan-produced value for sharing between workers, compressing large terms."
  @spec new(term()) :: t()
  def new(value) do
    opts =
      if :erlang.external_size(value) >= @compression_threshold, do: [compressed: 1], else: []

    %__MODULE__{data: :erlang.term_to_binary(value, opts)}
  end

  @doc "Unpack an in-memory artifact from this scanner or pass an ordinary value through."
  @spec read(term()) :: term()
  def read(%__MODULE__{data: data}), do: :erlang.binary_to_term(data, [:safe])
  def read(value), do: value
end
