defmodule Sobelow.TestEnv do
  @moduledoc false

  # A previous scan's named collectors would be reused with their accumulated
  # findings. Stop them normally to avoid killing the linked test process.
  @doc false
  @spec stop_collectors([module()], timeout()) :: :ok
  def stop_collectors(modules, timeout) do
    Enum.each(modules, fn module ->
      case Process.whereis(module) do
        nil -> :ok
        pid -> stop(pid, timeout)
      end
    end)
  end

  @spec stop(pid(), timeout()) :: :ok
  defp stop(pid, timeout) do
    GenServer.stop(pid, :normal, timeout)
  catch
    :exit, _ -> :ok
  end

  @doc false
  @spec reset_env(keyword()) :: :ok
  def reset_env(settings) do
    for {key, _} <- Application.get_all_env(:sobelow), do: Application.delete_env(:sobelow, key)
    Enum.each(settings, fn {key, value} -> Application.put_env(:sobelow, key, value) end)
  end

  @doc false
  @spec unset(String.t()) :: :ok
  def unset(key) do
    previous = System.get_env(key)
    System.delete_env(key)

    ExUnit.Callbacks.on_exit(fn ->
      if is_nil(previous), do: System.delete_env(key), else: System.put_env(key, previous)
    end)
  end
end
