defmodule Sobelow.FindingType do
  @moduledoc false

  defmacro __using__(_) do
    quote do
      def finding_modules do
        @submodules
      end

      def details do
        Enum.map(@submodules, fn sub ->
          apply(sub, :details, [])
        end)
      end

      def rules do
        Enum.map(@submodules, fn sub ->
          apply(sub, :rule, [])
        end)
      end

      defoverridable details: 0
    end
  end
end
