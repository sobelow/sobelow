defmodule Sobelow.Workspace do
  @moduledoc false

  alias Sobelow.Scan.Inputs
  alias Sobelow.ScanError

  @type kind :: :single | :shared | {:child, Path.t()}

  @doc """
  Plan the shared umbrella root followed by its children, or a single project outside
  workspace mode.
  """
  @spec projects(Sobelow.Request.t()) :: [{Sobelow.Request.t(), kind(), Path.t()}]
  def projects(%{workspace: false} = request), do: [{request, :single, "."}]

  def projects(request) do
    apps = Path.join(request.root, "apps")

    children =
      with {:ok, names} <- Inputs.ls(apps) do
        for name <- Enum.sort(names),
            root = Path.join(apps, name),
            match?({:ok, %{type: :directory}}, Inputs.lstat(root)),
            # Skip unrelated directories. An inaccessible or broken descriptor
            # must reach child analysis so the workspace cannot silently pass.
            Inputs.lstat(Path.join(root, "mix.exs")) != {:error, :enoent} do
          ignored = Enum.map(request.ignore_files, &Path.expand(&1, request.root))
          child = %{request | root: root, ignore_files: ignored}
          {child, {:child, request.root}, Path.join("apps", name)}
        end
      end

    if not is_list(children) or children == [] do
      raise ScanError, "Expected a workspace with projects under apps/*/mix.exs"
    end

    # The umbrella's config and dependencies belong to the shared root. A
    # child never imports another child's definitions or template index.
    [{request, :shared, "."} | children]
  end
end
