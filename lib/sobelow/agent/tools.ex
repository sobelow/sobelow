defmodule Sobelow.Agent.Tools do
  @moduledoc false

  # Used for both dispatch and published schemas. Input names stay binaries.
  @page %{
    "offset" => %{type: "integer", minimum: 0, maximum: 2_147_483_647},
    "limit" => %{type: "integer", minimum: 1, maximum: 25}
  }
  @scan %{type: "string", minLength: 1, maxLength: 64, description: "Scan reference or start"}
  @finding %{
    type: "string",
    minLength: 1,
    maxLength: 64,
    description: "Finding ref from that scan"
  }
  @target %{"scan" => @scan, "finding" => @finding}
  @definitions [
    {"sobelow_scan",
     "Scan the authorized workspace. Supply a scan reference to page through saved results.",
     Map.put(@page, "scan", @scan), []},
    {"sobelow_changes",
     "Compare from (default start) to another scan (default current). From start, the advisory decision covers all pages. A changed input requires review even at identical locations.",
     Map.merge(@page, %{"from" => @scan, "to" => @scan}), []},
    {"sobelow_explain",
     "Show one occurrence. Copy scan and finding from the change's explain_arguments. Save verify_arguments for the recheck. Offset counts steps.",
     Map.merge(@page, @target), ["scan", "finding"]},
    {"sobelow_rule",
     "Look up remediation guidance and a test idea by rule ID or name. Use rule_arguments when present.",
     %{"rule" => %{type: "string", minLength: 1, maxLength: 256}}, ["rule"]},
    {"sobelow_verify",
     "Recheck the whole task. For a target, copy scan and finding from the pre-repair explanation's verify_arguments as two top-level strings. Omitting both gives no target result.",
     Map.put(@target, "limit", @page["limit"]), []}
  ]

  @doc "Return the tool catalog with a closed input schema for each tool."
  @spec list() :: [map()]
  def list do
    for {name, description, fields, required} <- @definitions do
      schema = %{
        type: "object",
        properties: fields,
        required: required,
        additionalProperties: false
      }

      %{
        name: name,
        description: description,
        inputSchema: dependencies(schema, name),
        annotations: %{readOnlyHint: true, openWorldHint: false}
      }
    end
  end

  defp dependencies(schema, "sobelow_verify"),
    do: Map.put(schema, :dependentRequired, %{scan: ["finding"], finding: ["scan"]})

  defp dependencies(schema, _), do: schema

  @doc "Build a versioned error response with a recovery hint when available."
  @spec error(String.t(), atom()) :: map()
  def error(tool, reason) do
    result = %{schema_version: 1, ok: false, error: reason}

    case hint(tool, reason) do
      nil -> result
      text -> Map.put(result, :hint, text)
    end
  end

  defp hint(_, :unknown_scan),
    do:
      "This scan is unavailable. Request current results. They cannot reconstruct a lost target."

  defp hint("sobelow_rule", reason) when reason in [:unknown_rule, :invalid_arguments],
    do: "Use rule_arguments when present, otherwise supply the exact rule_id as rule."

  defp hint("sobelow_verify", reason) when reason in [:invalid_arguments, :unknown_finding],
    do:
      "Use only scan and finding from the earlier verify_arguments. Omit the wrapper key. An empty call cannot recheck that target."

  defp hint("sobelow_explain", reason) when reason in [:invalid_arguments, :unknown_finding],
    do:
      "Copy scan and finding from explain_arguments. Pair to with after.ref or from with before.ref."

  defp hint(_, _), do: nil

  @doc "Check the tool name, required fields and allowed values before dispatch."
  @spec validate(String.t(), term()) :: :ok | {:error, atom()}
  def validate(name, args) do
    case List.keyfind(@definitions, name, 0) do
      nil ->
        {:error, :unknown_tool}

      {_, _, fields, required} ->
        valid =
          is_map(args) and Enum.all?(required, &Map.has_key?(args, &1)) and
            Enum.all?(args, fn {key, value} -> valid?(Map.get(fields, key), value) end) and
            paired?(name, args)

        if valid, do: :ok, else: {:error, :invalid_arguments}
    end
  end

  defp valid?(%{type: "integer", minimum: min, maximum: max}, n),
    do: is_integer(n) and n >= min and n <= max

  defp valid?(%{type: "string", maxLength: max}, value),
    do: is_binary(value) and byte_size(value) in 1..max and String.valid?(value)

  defp valid?(_, _), do: false

  defp paired?("sobelow_verify", args),
    do: Map.has_key?(args, "scan") == Map.has_key?(args, "finding")

  defp paired?(_, _), do: true
end
