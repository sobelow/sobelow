defmodule Sobelow.Print do
  @moduledoc false
  alias Sobelow.Parse

  @doc "Render a text finding with optional source context and trace locations."
  @spec text(Sobelow.Finding.t(), [String.t()] | nil, Path.t(), boolean() | nil) :: String.t()
  def text(finding, headers, root, verbose) do
    metadata = headers || default_headers(finding)

    extra = if verbose, do: context_lines(finding, root), else: []

    header = finding_header(finding.type, finding.confidence)
    Enum.join([header] ++ metadata ++ extra ++ [finding_break()], "\n")
  end

  # A TLS option can share a config statement with credentials. Do not
  # display the surrounding statement, even if Config.Secrets was filtered.
  # Original nodes remain available to the historical fingerprint functions.
  defp context_lines(%{rule: rule, filename: path} = finding, root)
       when rule in [Sobelow.Config.TLSVerify, Sobelow.Config.WeakTLS] do
    if "config" in Path.split(path) or match?({:config, _, _}, finding.fun_source),
      do: [],
      else: code_lines(finding.fun_source, finding.vuln_source, finding.code_flows, root)
  end

  defp context_lines(finding, root) do
    code_lines(finding.fun_source, finding.vuln_source, finding.code_flows, root)
  end

  defp default_headers(finding) do
    function =
      if finding.fun_name == "",
        do: [],
        else: [finding_fun_metadata(finding.fun_name, finding.fun_line_no)]

    [finding_file_name(finding.filename), finding_line(finding.vuln_line_no)] ++
      function ++ [finding_variable(finding.vuln_variable)]
  end

  @doc "Format one colored summary with a file and line number."
  @spec compact(Sobelow.Finding.t()) :: String.t()
  def compact(finding) do
    {color, _} = finding_confidence(finding.confidence)
    "#{color}[+]#{IO.ANSI.reset()} #{finding.type} - #{finding.filename}:#{finding.vuln_line_no}"
  end

  @doc "Format a single file and line diagnostic for Flycheck."
  @spec flycheck(Sobelow.Finding.t()) :: String.t()
  def flycheck(finding), do: "#{finding.filename}:#{finding.vuln_line_no}: #{finding.type}"

  @doc "Combine the type with its color-coded confidence label."
  @spec finding_header(String.t(), Sobelow.Finding.confidence()) :: String.t()
  def finding_header(type, severity) do
    {color, confidence} = finding_confidence(severity)
    color <> type <> " - #{confidence} Confidence" <> IO.ANSI.reset()
  end

  @doc "Format the file header without changing the supplied path."
  @spec finding_file_name(Path.t()) :: String.t()
  def finding_file_name(filename) do
    "File: #{filename}"
  end

  @doc "Format a line number or read it from a quoted expression."
  @spec finding_line(non_neg_integer() | Macro.t()) :: String.t()
  def finding_line(line_no) when is_integer(line_no) do
    "Line: #{line_no}"
  end

  def finding_line(finding) do
    "Line: #{Parse.get_fun_line(finding)}"
  end

  @doc "Format a definition label, preserving quoted function names."
  @spec finding_fun_metadata(Macro.t(), non_neg_integer() | String.t()) :: String.t()
  def finding_fun_metadata({_, _, _} = name, line_no),
    do: finding_fun_metadata(Macro.to_string(name), line_no)

  def finding_fun_metadata(fun_name, line_no) do
    "Function: #{fun_name}:#{line_no}"
  end

  @doc "Render the variable label, including quoted expressions."
  @spec finding_variable(Macro.t()) :: String.t()
  def finding_variable({_, _, _} = var) do
    {var, [], []} |> Macro.to_string() |> finding_variable()
  end

  def finding_variable(var) do
    "Variable: #{var}"
  end

  @doc "Return the ANSI color and display label for a confidence grade."
  @spec finding_confidence(Sobelow.Finding.confidence()) :: {String.t(), String.t()}
  def finding_confidence(severity) do
    case severity do
      :high -> {IO.ANSI.red(), "High"}
      :medium -> {IO.ANSI.yellow(), "Medium"}
      :low -> {IO.ANSI.green(), "Low"}
    end
  end

  @doc "Return the separator between text findings."
  @spec finding_break() :: String.t()
  def finding_break do
    "\n-----------------------------------------------\n"
  end

  defp code_lines(fun, finding, flows, root) do
    paths =
      Enum.flat_map(flows, fn steps ->
        ["\nPossible path" | Enum.map(steps, &location(&1, root))]
      end)

    paths ++ List.wrap(snippet(fun, finding))
  end

  defp location({file, line, column, message}, root) do
    file = Path.relative_to(file, root)
    position = Enum.take_while([line, column], &(is_integer(&1) and &1 > 0))
    "  #{Enum.join([file | position], ":")}  #{message}"
  end

  @doc "Grade a template value as medium for a parameter or connection input, otherwise low."
  @spec get_sev([atom()], Macro.t()) :: :medium | :low
  def get_sev(params, var) do
    do_get_sev(params, var, :medium, :low)
  end

  @doc "Honor an explicit grade or infer the highest confidence across the matched variables."
  @spec get_sev([atom()], Macro.t(), Sobelow.Finding.confidence() | nil | false) ::
          Sobelow.Finding.confidence()
  def get_sev(params, vars, severity) when is_list(vars) do
    Enum.map(vars, &get_sev(params, &1, severity))
    |> get_highest_sev()
  end

  def get_sev(params, var, false) do
    do_get_sev(params, var, :high, :medium)
  end

  def get_sev(params, var, nil) do
    do_get_sev(params, var, :high, :medium)
  end

  def get_sev(_params, _var, severity) do
    severity
  end

  @spec do_get_sev([atom()], Macro.t(), :medium, :low) :: :medium | :low
  @spec do_get_sev([atom()], Macro.t(), :high, :medium) :: :high | :medium
  defp do_get_sev(params, var, high, low) do
    params = ["conn.params" | params]

    case Enum.member?(params, var) do
      true -> high
      false -> low
    end
  end

  defp get_highest_sev(sevs) do
    cond do
      Enum.member?(sevs, :high) -> :high
      Enum.member?(sevs, :medium) -> :medium
      true -> :low
    end
  end

  defp snippet(nil, nil), do: nil
  defp snippet(nil, :highlight_all), do: nil
  defp snippet(nil, out) when is_binary(out), do: "\n\n" <> out

  defp snippet(fun, :highlight_all) do
    "\n\n" <> IO.ANSI.light_magenta() <> Macro.to_string(fun) <> IO.ANSI.reset()
  end

  defp snippet(fun, find) do
    {ast, highlights} = highlight_variables(fun, find)
    "\n\n" <> add_highlights(Macro.to_string(ast), highlights)
  end

  defp highlight_variables(fun, find) do
    {new_ast, highlights} =
      Macro.prewalk(fun, %{}, fn ast, acc ->
        case ast do
          ^find ->
            highlight_key = make_highlight_key(acc)
            updated_acc = Map.put(acc, highlight_key, ast)
            {String.to_atom(highlight_key), updated_acc}

          # normalizes template variables
          {{_, _, [{_, _, [:EEx, :Engine]}, _]}, _, [{:var!, _, [{:assigns, _, _}]}, key]} ->
            {"@#{key}", acc}

          _ ->
            {ast, acc}
        end
      end)

    {new_ast, highlights}
  end

  defp add_highlights(code_string, highlights) do
    Enum.reduce(highlights, code_string, fn {highlight_key, ast}, acc ->
      highlighted = IO.ANSI.light_magenta() <> Macro.to_string(ast) <> IO.ANSI.reset()
      String.replace(acc, ":" <> highlight_key, highlighted)
    end)
  end

  defp make_highlight_key(acc) do
    "__sobelow_highlight_#{map_size(acc)}__"
  end
end
