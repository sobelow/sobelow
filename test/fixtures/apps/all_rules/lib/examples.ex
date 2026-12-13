# Parser input only. None of these declarations are compiled or executed.
defmodule ChecksWeb.ExampleController do
  use ChecksWeb, :controller

  def respond(conn, input) do
    raw(input)
    html(conn, input)
    send_resp(conn, 200, input)
    put_resp_content_type(conn, input)
    send_file(conn, 200, input)
    send_download(conn, {:file, input})
  end

  def query(_conn, input) do
    Ecto.Adapters.SQL.query(Repo, input, [])
    Ecto.Adapters.SQL.stream(Repo, input, [])
    File.read(input)
    System.cmd(input, [])
    :os.cmd(input)
  end

  def evaluate(_conn, input) do
    EEx.eval_string(input)
    Code.eval_string(input)
    Code.compile_string(input)
    :file.eval(input)
    :erlang.binary_to_term(input)
  end

  def convert(_conn, input) do
    String.to_atom(input)
    List.to_atom(input)
    :erlang.binary_to_atom(input, :utf8)
    Jason.decode(input, keys: :atoms)
    Module.concat(App, input)
    :file.consult(input)
    Regex.compile(input)
  end

  def parse(_conn, input) do
    :zip.unzip(input, [:memory])
    :zlib.gunzip(input)
    :erl_tar.extract(input, [:memory])
    :xmerl_scan.string(input, allow_entities: true)
    io = File.open!(input, [:compressed])
    IO.binread(io, :all)
  end

  def algorithms(_conn, input) do
    :crypto.hash(:md5, input)
    :crypto.crypto_one_time(:aes_128_ecb, key, input, true)
    :public_key.sign(input, :sha, key)
    :ssl.connect(input, 443, verify: :verify_none, versions: [:tlsv1])
  end
end
