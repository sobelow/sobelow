defmodule Sobelow.Traversal.FileModule do
  @moduledoc """
  # Directory Traversal in `File` function

  This submodule checks for directory traversal vulnerabilities in the `File`
  module.

  Ensure that the path passed to `File` functions is not user-controlled.

  File checks can be ignored with the following command:

      $ mix sobelow -i Traversal.FileModule
  """
  @uid 19
  @finding_type "Traversal.FileModule: Directory Traversal in `File` function"

  use Sobelow.Finding.Definition

  alias Sobelow.Parse.Flow

  @file_funcs [
    :read,
    :read!,
    :write,
    :write!,
    :rm,
    :rm!,
    :rm_rf,
    :open,
    :open!,
    :chmod,
    :chmod!,
    :chown,
    :chown!,
    :mkdir,
    :mkdir!,
    :mkdir_p,
    :mkdir_p!,
    :stream,
    :stream!
  ]
  @double_file_funcs [:cp, :copy, :cp!, :copy!, :cp_r, :cp_r!, :ln, :ln!, :ln_s, :ln_s!]

  @doc false
  @spec path_indexes(atom()) :: [non_neg_integer()]
  def path_indexes(name) when name in @file_funcs, do: [0]
  def path_indexes(name) when name in @double_file_funcs, do: [0, 1]
  def path_indexes(_), do: []

  @doc "Send findings about filesystem paths to the legacy collector."
  @spec run(Macro.t(), map()) :: :ok
  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
  @spec findings(Macro.t(), map()) :: [Sobelow.Finding.t()]
  def findings(fun, meta_file) do
    confidence = if !meta_file.controller?, do: :low

    first =
      Enum.flat_map(@file_funcs ++ @double_file_funcs, fn file_func ->
        "Traversal.FileModule: Directory Traversal in `File.#{file_func}`"
        |> Finding.init(meta_file.filename, confidence)
        |> Finding.multi_from_def(
          fun,
          parse_def(fun, file_func),
          Flow.for_argument(meta_file, 0),
          0
        )
      end)

    second =
      Enum.flat_map(@double_file_funcs, fn file_func ->
        "Traversal.FileModule: Directory Traversal in `File.#{file_func}`"
        |> Finding.init(meta_file.filename, confidence)
        |> Finding.multi_from_def(
          fun,
          parse_second_def(fun, file_func),
          Flow.for_argument(meta_file, 1),
          1
        )
      end)

    first ++ second
  end

  @doc "Find dynamic paths in the first argument of the selected file operation."
  @spec parse_def(Macro.t(), atom()) :: Sobelow.Finding.definition()
  def parse_def(fun, type) do
    Parse.get_fun_vars_and_meta(fun, 0, type, [:File])
  end

  @doc "Find dynamic destination paths for operations with two file arguments."
  @spec parse_second_def(Macro.t(), atom()) :: Sobelow.Finding.definition()
  def parse_second_def(fun, type) do
    Parse.get_fun_vars_and_meta(fun, 1, type, [:File])
  end
end
