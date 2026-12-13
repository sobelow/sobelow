# Independent of the scanner. Expectations are attached to the line AFTER
# each annotation and are shared across all three executable revisions.
defmodule Sobelow.Benchmark.QualityCases do
  @moduledoc false
  @root Path.expand("../test/fixtures/apps/quality", __DIR__)

  def root, do: @root

  def labels do
    dir = Path.join(@root, "lib")

    for file <- dir |> File.ls!() |> Enum.sort(),
        Path.extname(file) == ".ex",
        path = Path.join(dir, file),
        {line, number} <- File.stream!(path) |> Enum.with_index(1),
        String.starts_with?(String.trim(line), "# expect ") do
      ["#", "expect", name, class, rule, arg] = String.split(line)

      %{
        name: name,
        class: class,
        argument: String.to_integer(arg),
        site: {Path.relative_to(path, @root), number + 1, rule}
      }
    end
  end

  def request_origin do
    file = "lib/page_controller.ex"

    [line] =
      for {text, index} <- Path.join(@root, file) |> File.stream!() |> Enum.with_index(1),
          String.trim(text) == "# origin request",
          do: index + 1

    {file, line}
  end

  # SARIF is available on the frozen build too. Check source, destination
  # and argument as well as the number of results at each labeled site.
  def score(%{"runs" => [run]}) do
    unless match?(
             [%{"executionSuccessful" => true, "toolExecutionNotifications" => []}],
             run["invocations"]
           ) do
      raise "quality fixture requires a complete run without diagnostics"
    end

    labels = labels()
    origin = request_origin()
    rows = Enum.group_by(Map.fetch!(run, "results"), &site/1)
    if Map.keys(rows) -- Enum.map(labels, & &1.site) != [], do: raise("unlabeled result")

    observations =
      Enum.map(labels, fn label ->
        result =
          case Map.get(rows, label.site, []) do
            [] -> nil
            [one] -> one
            _ -> raise "duplicate result for #{label.name}"
          end

        if result && result["level"] not in ["error", "warning"], do: raise("unknown SARIF level")
        high = result["level"] == "error"
        traced = trace?(result, label, origin)

        met =
          case label.class do
            "request" ->
              high and traced

            "clean" ->
              is_nil(result)

            other when other in ~w(fixed unknown unreachable) ->
              not is_nil(result) and not high and not traced
          end

        %{
          name: label.name,
          class: label.class,
          present: not is_nil(result),
          high: high,
          traced: traced,
          met: met
        }
      end)

    summary =
      observations
      |> Enum.group_by(& &1.class)
      |> Map.new(fn {key, cases} ->
        {key,
         %{
           total: length(cases),
           reported: Enum.count(cases, & &1.present),
           high: Enum.count(cases, & &1.high),
           traced: Enum.count(cases, & &1.traced),
           met: Enum.count(cases, & &1.met)
         }}
      end)

    %{summary: summary, missed: for(x <- observations, not x.met, do: x.name)}
  end

  defp site(%{"ruleId" => rule, "locations" => [location]}) do
    {file, line} = position(location)
    {file, line, rule}
  end

  defp position(%{
         "physicalLocation" => %{
           "artifactLocation" => %{"uri" => file},
           "region" => %{"startLine" => line}
         }
       }),
       do: {file, line}

  defp trace?(%{"codeFlows" => flows, "locations" => [location]}, label, origin) do
    unless flows != [] and Enum.all?(flows, &valid_path?(&1, position(location), label, origin)) do
      raise "incomplete trace or wrong origin, destination or argument for #{label.name}"
    end

    true
  end

  defp trace?(_, _, _), do: false

  defp valid_path?(
         %{"threadFlows" => [%{"locations" => [first, _ | _] = steps}]},
         target,
         label,
         origin
       ) do
    last = List.last(steps)["location"]

    (label.class != "request" or position(first["location"]) == origin) and
      position(last) == target and
      String.ends_with?(last["message"]["text"], "argument #{label.argument + 1} here")
  end

  defp valid_path?(_, _, _, _), do: false
end
