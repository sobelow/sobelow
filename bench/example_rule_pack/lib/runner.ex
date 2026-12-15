defmodule ExamplePack.Runner do
  def main([root]) do
    case Sobelow.scan(root: root, rule_packs: [ExamplePack], only: ["ExamplePack"], exit: :high) do
      {:ok, report} ->
        IO.puts(Sobelow.Report.render(report, "json-v2"))
        System.halt(report.exit_status)

      {:error, error} ->
        IO.puts(:stderr, Exception.message(error))
        System.halt(2)
    end
  end

  def main(_) do
    IO.puts(:stderr, "Usage: example_pack PATH")
    System.halt(2)
  end
end
