defmodule Sobelow.SafeWrite do
  @moduledoc false
  import Bitwise, only: [band: 2]

  # An atomic directory claim also coordinates independent CLI VMs. Fail rather
  # than steal a lock: after an uncatchable interruption an orphan must be
  # removed by the operator once no writer is running.
  @doc """
  Hold the destination's lock directory for a write, releasing it even if the callback raises.
  """
  @spec transaction!(Path.t(), (-> result)) :: result when result: term()
  def transaction!(path, fun) do
    lock = path <> ".sobelow-lock"

    case File.mkdir(lock) do
      :ok ->
        try do
          fun.()
        after
          File.rmdir(lock)
        end

      {:error, :eexist} ->
        raise Sobelow.ScanError,
              "#{path} is locked; retry when the writer finishes (lock: #{lock})."

      {:error, reason} ->
        raise Sobelow.ScanError, "Could not lock #{path}: #{:file.format_error(reason)}"
    end
  end

  # A report must not overwrite its review input, including via a hard link,
  # a file symlink, or two names for the same parent of a new file.
  @doc "Check whether two paths name the same file or would create the same destination."
  @spec same_file?(Path.t(), Path.t()) :: boolean()
  def same_file?(left, right) do
    Path.expand(left) == Path.expand(right) or same_identity?(left, right) or
      same_destination?(target(left, 0), target(right, 0))
  end

  defp same_destination?({:ok, left, _}, {:ok, right, _}) do
    basename(left) == basename(right) and
      same_identity?(Path.dirname(left), Path.dirname(right))
  end

  defp same_destination?(_, _), do: false

  # A new target has no file identity yet. Compare its name on the same
  # basis as its parent when the Windows filesystem folds case.
  defp basename(path) do
    name = Path.basename(path)
    if match?({:win32, _}, :os.type()), do: String.downcase(name), else: name
  end

  defp same_identity?(left, right) do
    with {:ok, a} <- File.stat(left), {:ok, b} <- File.stat(right) do
      Sobelow.IO.identity(left, a) == Sobelow.IO.identity(right, b)
    else
      _ -> false
    end
  end

  @doc "Sync a temporary file beside the destination and replace the resolved target by rename."
  @spec write(Path.t(), iodata()) :: :ok | {:error, atom()}
  def write(path, contents) do
    with {:ok, target, mode} <- target(path, 0) do
      suffix = :crypto.strong_rand_bytes(12) |> Base.encode16(case: :lower)
      temporary = target <> ".sobelow-#{suffix}.tmp"

      with {:ok, file} <- :file.open(temporary, [:write, :binary, :exclusive]) do
        try do
          result = persist(file, contents)

          with :ok <- result,
               :ok <- permissions(temporary, mode),
               do: File.rename(temporary, target)
        after
          File.rm(temporary)
        end
      end
    end
  end

  defp persist(file, contents) do
    result = with :ok <- :file.write(file, contents), do: :file.sync(file)
    close = :file.close(file)
    with :ok <- result, do: close
  end

  @doc "Write atomically and raise a scan error on failure."
  @spec write!(Path.t(), iodata()) :: :ok
  def write!(path, contents) do
    case write(path, contents) do
      :ok ->
        :ok

      {:error, reason} ->
        raise Sobelow.ScanError, "Could not write #{path}: #{:file.format_error(reason)}"
    end
  end

  defp target(_path, depth) when depth > 40, do: {:error, :eloop}

  defp target(path, depth) do
    case File.lstat(path) do
      {:ok, %{type: :symlink}} ->
        with {:ok, linked} <- File.read_link(path) do
          # Leave dot segments for the OS; a directory symlink followed by
          # `..` is not equivalent to lexical normalization.
          linked =
            if Path.type(linked) == :relative,
              do: Path.join(Path.dirname(path), linked),
              else: linked

          target(linked, depth + 1)
        end

      {:ok, %{type: :directory}} ->
        {:error, :eisdir}

      {:ok, %{type: :regular, access: access, mode: mode}} when access in [:write, :read_write] ->
        {:ok, path, band(mode, 0o777)}

      {:ok, %{type: :regular}} ->
        {:error, :eacces}

      {:ok, _} ->
        {:error, :einval}

      {:error, :enoent} ->
        {:ok, path, nil}

      error ->
        error
    end
  end

  defp permissions(_path, nil), do: :ok
  defp permissions(path, mode), do: File.chmod(path, mode)
end
