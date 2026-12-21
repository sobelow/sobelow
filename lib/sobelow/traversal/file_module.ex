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
  def path_indexes(name) when name in @file_funcs, do: [0]
  def path_indexes(name) when name in @double_file_funcs, do: [0, 1]
  def path_indexes(_), do: []

  def run(fun, meta_file), do: findings(fun, meta_file) |> Print.add_findings(__MODULE__)

  @doc false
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

  def parse_def(fun, type) do
    Parse.get_fun_vars_and_meta(fun, 0, type, [:File])
  end

  def parse_second_def(fun, type) do
    Parse.get_fun_vars_and_meta(fun, 1, type, [:File])
  end
end
