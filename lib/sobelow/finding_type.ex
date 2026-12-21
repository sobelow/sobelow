defmodule Sobelow.FindingType do
  @moduledoc false

  defmacro __using__(_) do
    quote do
      @doc "List the category's checks in registry order."
      @spec finding_modules() :: [module()]
      def finding_modules do
        @submodules
      end

      @doc "Return help for this category or its individual checks."
      @spec details() :: [String.t()] | String.t()
      def details do
        Enum.map(@submodules, fn sub ->
          apply(sub, :details, [])
        end)
      end

      @doc "Collect the SARIF descriptors for this category."
      @spec rules() :: [map()]
      def rules do
        Enum.map(@submodules, fn sub ->
          apply(sub, :rule, [])
        end)
      end

      defoverridable details: 0
    end
  end
end
