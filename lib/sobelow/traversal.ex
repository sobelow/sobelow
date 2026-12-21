defmodule Sobelow.Traversal do
  @moduledoc """
  # Path Traversal

  Path traversal vulnerabilities are a result of
  interacting with the filesystem using untrusted input.
  This class of vulnerability may result in file disclosure,
  code execution, denial of service, and other issues.

  Read more about Path Traversal here:
  https://www.owasp.org/index.php/Path_Traversal

  If you wish to learn more about the specific vulnerabilities
  found within the Path Traversal category, you may run the
  following commands to find out more:

            $ mix sobelow -d Traversal.SendFile
            $ mix sobelow -d Traversal.FileModule
            $ mix sobelow -d Traversal.SendDownload

  Path Traversal checks of all types can be ignored with the following command:

      $ mix sobelow -i Traversal
  """
  @submodules Sobelow.Registry.checks(__MODULE__)

  use Sobelow.FindingType

  @doc "Run the selected path traversal checks for one definition, respecting inline skips."
  @spec get_vulns(Macro.t(), map(), Path.t() | nil, [module()]) :: :ok
  def get_vulns(fun, meta_file, _web_root, skip_mods \\ []) do
    allowed = Sobelow.allowed_checks(__MODULE__, @submodules, skip_mods)

    Enum.each(allowed, fn mod ->
      apply(mod, :run, [fun, meta_file])
    end)
  end

  @doc "Return the category overview printed by the CLI."
  @spec details() :: String.t()
  def details do
    @moduledoc
  end
end
