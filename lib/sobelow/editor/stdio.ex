defmodule Sobelow.Editor.Stdio do
  @moduledoc false

  # A save never needs the buffer contents. Bound the amount a malformed
  # Content-Length can ask the VM to read in a single request.
  @max_bytes 16 * 1024 * 1024

  @doc """
  Read one bounded frame, distinguishing invalid JSON from framing errors and end of input.
  """
  @spec read(IO.device(), pos_integer() | nil) ::
          {:ok, term()} | {:error, Jason.DecodeError.t()} | :error | :eof
  def read(input, length \\ nil) do
    case IO.binread(input, :line) do
      :eof when is_nil(length) -> :eof
      blank when blank in ["\r\n", "\n"] and is_integer(length) -> body(input, length)
      header when is_binary(header) -> header(input, header, length)
      _ -> :error
    end
  end

  defp header(input, header, length) do
    case String.split(header, ":", parts: 2) do
      [key, value] ->
        if String.downcase(key) == "content-length",
          do: length(input, String.trim(value), length),
          else: read(input, length)

      _ ->
        :error
    end
  end

  defp length(input, value, nil) do
    case Integer.parse(value) do
      {n, ""} when n > 0 and n <= @max_bytes -> read(input, n)
      _ -> :error
    end
  end

  defp length(_, _, _), do: :error

  defp body(input, length) do
    case IO.binread(input, length) do
      data when byte_size(data) == length -> Jason.decode(data)
      _ -> :error
    end
  end

  @doc "Write a JSON-RPC packet with its encoded byte length."
  @spec write(IO.device(), map()) :: :ok | {:error, term()}
  def write(output, packet) do
    bytes = Jason.encode_to_iodata!(Map.put(packet, :jsonrpc, "2.0"))

    IO.binwrite(output, [
      "Content-Length: ",
      to_string(IO.iodata_length(bytes)),
      "\r\n\r\n",
      bytes
    ])
  end
end
