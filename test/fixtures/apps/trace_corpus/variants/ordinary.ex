defmodule TraceCorpus.Ordinary do
  alias TraceCorpus.Reader

  def handle_params(params, _uri, state) do
    Reader.read(params["path"])
    {:noreply, state}
  end
end
