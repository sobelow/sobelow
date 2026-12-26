defmodule SobelowTest.PipeTest do
  use ExUnit.Case
  import Sobelow, only: [vuln?: 1]
  alias Sobelow.DOS.StringToAtom
  alias Sobelow.Misc.BinToTerm

  @spec detected?(String.t(), module()) :: boolean()
  defp detected?(source, rule),
    do: source |> Code.string_to_quoted!() |> rule.parse_def() |> vuln?()

  test "Simple Pipe" do
    func = """
    def show(conn, %{"page" => page}) do
      template = page |> String.to_atom()
      render conn, template
    end
    """

    assert detected?(func, StringToAtom)
  end

  test "Nested Pipe" do
    func = """
    def show(conn, %{"page" => page}) do
      template = page |> Page.get_template() |> String.to_atom()
      render conn, template
    end
    """

    assert detected?(func, StringToAtom)
  end

  test "Piped String is not vulnerable" do
    func = """
    def show(conn, %{"page" => page}) do
      template = "page" |> String.to_atom()
      render conn, template, var: page
    end
    """

    refute detected?(func, StringToAtom)
  end

  test "Pipe in function" do
    func = """
    def show(conn, %{"page" => page}) do
      render conn, page |> String.to_atom()
    end
    """

    assert detected?(func, StringToAtom)
  end

  test "Pipe in piped function" do
    func = """
    def show(conn, %{"page" => page}) do
      conn
      |> render(page |> String.to_atom)
    end
    """

    assert detected?(func, StringToAtom)
  end

  test "Unpiped in piped function" do
    func = """
    def show(conn, %{"page" => page}) do
      conn
      |> render(String.to_atom(page))
    end
    """

    assert detected?(func, StringToAtom)
  end

  test "Unpiped anonymous function in piped function" do
    func = """
    def show(conn, %{"pages" => pages}) do
      pages
      |> Enum.each(&String.to_atom/1)
    end
    """

    assert detected?(func, StringToAtom)
  end

  test "Pipe to erlang module" do
    func = """
    def show(conn, %{"data" => data}) do
      data |> :erlang.binary_to_term()
    end
    """

    assert detected?(func, BinToTerm)
  end

  test "Unpiped erlang module in piped function" do
    func = """
    def show(conn, %{"page" => page}) do
      conn
      |> func(:erlang.binary_to_term(page))
    end
    """

    assert detected?(func, BinToTerm)
  end

  test "Safe unpiped in piped function" do
    func = """
    def show(conn, %{"page" => page}) do
      conn
      |> render(String.to_atom("index"))
    end
    """

    refute detected?(func, StringToAtom)
  end
end
