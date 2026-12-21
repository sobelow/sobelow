defmodule Sobelow.Finding.Definition do
  @moduledoc false

  defmacro __using__(_) do
    quote do
      alias Sobelow.Finding
      alias Sobelow.Parse
      alias Sobelow.Print
      alias Sobelow.Utils

      def details do
        @moduledoc
      end

      def id do
        "SBLW" <> String.pad_leading("#{@uid}", 3, "0")
      end

      def rule do
        [name, description] = String.split(@finding_type, ":", parts: 2)

        description = String.trim(description)

        rule_details =
          details()
          |> String.split("\n\n")
          |> Enum.map_join("\n\n", fn para -> String.replace(para, "\n", " ") end)

        %{
          id: id(),
          name: name,
          shortDescription: %{text: description},
          fullDescription: %{text: description},
          help: %{
            text: rule_details,
            markdown: rule_details
          }
        }
      end

      @doc false
      @spec confidence_policy(struct()) :: :infer | :ceiling | :rule
      def confidence_policy(_finding), do: :infer

      defoverridable details: 0, confidence_policy: 1
    end
  end
end
