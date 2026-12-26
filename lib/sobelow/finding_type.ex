defmodule Sobelow.FindingType do
  @moduledoc false

  @doc "Define category membership, rule descriptors and overridable help from `@submodules`."
  @spec __using__(Macro.t()) :: Macro.t()
  defmacro __using__(opts) do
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

      if unquote(opts == [dispatch: :function]) do
        @doc "Run the selected checks for one definition, respecting inline skips."
        @spec get_vulns(Macro.t(), map(), Path.t() | nil, [module()]) :: :ok
        def get_vulns(fun, meta_file, _web_root, skip_mods \\ []) do
          checks = Sobelow.allowed_checks(__MODULE__, @submodules, skip_mods)
          Enum.each(checks, & &1.run(fun, meta_file))
        end
      end
    end
  end
end
