defmodule Sobelow.Config.TLSOptions do
  @moduledoc false

  alias Sobelow.{Finding, Lexical, Parse, Print, Scan, Utils}

  @doc "Send TLS findings from the selected files to the legacy collector."
  @spec run(module(), String.t(), Path.t(), [String.t()], [map()]) :: :ok
  def run(check, type, dir_path, configs, files) do
    findings(check, type, dir_path, configs, files) |> Print.add_findings(check)
  end

  @doc "Check configuration and source calls while retaining inline suppression evidence."
  @spec findings(module(), String.t(), Path.t(), [String.t()], [map()]) :: [Sobelow.Finding.t()]
  def findings(check, type, dir_path, configs, files) do
    settings =
      Enum.flat_map(configs, &scan_file(check, type, Path.join(dir_path, &1), MapSet.new()))

    settings ++
      Enum.flat_map(files, fn file ->
        # Discovery has already warned about unreadable sources.
        if Map.get(file, :tls_options?, true) and
             match?({:ok, _}, Sobelow.Scan.source(file.file_path)) do
          scan_file(check, type, file.file_path, skipped_functions(file, check))
        else
          []
        end
      end)
  end

  defp scan_file(check, type, path, skipped) do
    Scan.protect(path, check, [], fn -> matches(check, type, path, skipped) end)
  end

  defp matches(check, type, path, skipped) do
    ast = Parse.ast(path)

    Lexical.with_context(Lexical.index(path, ast).calls, fn ->
      matches = check.parse_def(ast, skipped)
      active = Enum.map(matches, &finding(type, path, &1))

      if Sobelow.Scan.next?() and MapSet.size(skipped) > 0 do
        ignored = check.parse_def(ast) -- matches
        active ++ Enum.map(ignored, &%{finding(type, path, &1) | suppression: :inline})
      else
        active
      end
    end)
  end

  defp finding(type, path, {call, confidence}) do
    %{
      Finding.init(type, Utils.normalize_path(path), confidence)
      | vuln_source: call,
        vuln_line_no: Parse.get_fun_line(call),
        vuln_col_no: Parse.get_fun_column(call),
        fun_source: call
    }
  end

  defp skipped_functions(file, check) do
    for context <- file.scan_contexts,
        {{fun, skips}, _lexical} <- context.functions,
        Sobelow.get_env(:skip),
        Enum.any?(skips, &(Sobelow.get_mod(&1) in [check, Sobelow.Config])),
        into: MapSet.new(),
        do: fun
  end
end
