defmodule Sobelow.TestEnv do
  @moduledoc false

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
