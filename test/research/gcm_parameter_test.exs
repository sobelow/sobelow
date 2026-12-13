defmodule Sobelow.Research.GCMParameterTest do
  use ExUnit.Case, async: true

  alias Sobelow.{Lexical, Parse}
  alias Sobelow.Parse.Propagation

  @api [{:crypto, :crypto_one_time_aead, [6, 7]}]
  @algorithms [:aes_128_gcm, :aes_192_gcm, :aes_256_gcm]
  @literal ~S'"000000000000"'
  @arguments "key, #{@literal}, data, aad"

  test "the runtime provides the expected AEAD arities and binary comparison contract" do
    assert Code.ensure_loaded?(:crypto)
    for arity <- [6, 7], do: assert(function_exported?(:crypto, :crypto_one_time_aead, arity))

    if String.to_integer(System.otp_release()) >= 25 do
      assert function_exported?(:crypto, :hash_equals, 2)
      assert apply(:crypto, :hash_equals, ["ab", "ab"])
      refute apply(:crypto, :hash_equals, ["ab", "cd"])
      assert_raise ArgumentError, fn -> apply(:crypto, :hash_equals, ["ab", "a"]) end
    else
      refute function_exported?(:crypto, :hash_equals, 2)
    end
  end

  test "resolved encryption, the IV position and literal bytes provide the evidence" do
    assert candidate?(":crypto.crypto_one_time_aead(:aes_256_gcm, #{@arguments}, true)")

    assert candidate?(
             ":aes_128_gcm |> crypto_one_time_aead(#{@arguments}, 16, true)",
             "import :crypto, only: [crypto_one_time_aead: 7]"
           )

    for {fun, var} <- [{"encrypt_token", "nonce"}, {"pick", "x"}] do
      assert candidate?(
               ":crypto.crypto_one_time_aead(:aes_256_gcm, key, #{@literal}, data.#{var}, aad, true)"
             )

      refute candidate?(
               ":crypto.crypto_one_time_aead(:aes_256_gcm, key, data.#{var}, data, aad, true)"
             )

      assert candidate?(
               """
               #{var} = #{@literal}
               :crypto.crypto_one_time_aead(:aes_192_gcm, key, #{var}, data, aad, true)
               """,
               "",
               fun
             )
    end
  end

  test "one literal still matches a per-operation key and a deterministic test vector" do
    assert candidate?(
             ":crypto.crypto_one_time_aead(:aes_256_gcm, :crypto.strong_rand_bytes(32), #{@literal}, data, aad, true)"
           )

    assert candidate?(
             ":crypto.crypto_one_time_aead(:aes_128_gcm, <<0::128>>, #{@literal}, <<>>, <<>>, true)"
           )
  end

  test "abstains outside the selected algorithm, mode, arity, scope and value flow" do
    for expr <- [
          ":crypto.crypto_one_time_aead(:aes_256_gcm, #{@arguments}, tag, false)",
          ":crypto.block_decrypt(:aes_cbc128, key, iv, data)",
          ":crypto.crypto_one_time_aead(:aes_128_ccm, #{@arguments}, true)",
          ":crypto.crypto_one_time_aead(algorithm, #{@arguments}, true)",
          ":crypto.crypto_one_time_aead(:aes_256_gcm, #{@arguments}, encrypt?)",
          ":crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, data, #{@literal}, true)",
          ":crypto.crypto_one_time_aead(:aes_256_gcm, key, <<0::96>>, data, aad, true)",
          ":crypto.crypto_one_time_aead(:aes_256_gcm, key, <<0>>, data, aad, true)",
          "Other.crypto_one_time_aead(:aes_256_gcm, #{@arguments}, true)",
          "crypto_one_time_aead(:aes_256_gcm, #{@arguments}, true)",
          ":crypto.crypto_one_time_aead(:aes_256_gcm, #{@arguments})",
          "&:crypto.crypto_one_time_aead/6",
          "&:crypto.crypto_one_time_aead(:aes_256_gcm, &1, #{@literal}, data, aad, true)",
          "fn -> :crypto.crypto_one_time_aead(:aes_256_gcm, #{@arguments}, true) end",
          "v = #{@literal}\nv = iv\n:crypto.crypto_one_time_aead(:aes_256_gcm, key, v, data, aad, true)",
          "v = if flag, do: iv, else: #{@literal}\n:crypto.crypto_one_time_aead(:aes_256_gcm, key, v, data, aad, true)",
          "v = wrap(#{@literal})\n:crypto.crypto_one_time_aead(:aes_256_gcm, key, v, data, aad, true)"
        ] do
      refute candidate?(expr), expr
    end
  end

  test "benign sampling, KDF inputs and comparisons are outside this proposal regardless of names" do
    for expr <- [
          "Enum.shuffle(values)",
          ":rand.uniform(10)",
          "Enum.random(values)",
          ":crypto.hash(:sha256, data) == public_checksum",
          ":crypto.pbkdf2_hmac(:sha256, data, salt, 600_000, 32)",
          ":crypto.pbkdf2_hmac(:sha256, :crypto.hash(:sha256, data), salt, 600_000, 32)",
          "if :crypto.mac(:hmac, :sha256, key, data) == supplied, do: :ok, else: :error",
          "Plug.Crypto.secure_compare(data, supplied)",
          "Plug.Crypto.masked_compare(data, supplied, mask)",
          ":crypto.hash_equals(data, supplied)"
        ],
        name <- ["generate_token", "process"] do
      refute candidate?(expr, "", name), expr
    end
  end

  # Deliberately narrow. Parse inert examples and require the top-level
  # result to be the actual call. A binding must dominate the call without
  # any intervening reassignment, wrapper or branch.
  defp candidate?(body, imports \\ "", name \\ "run") do
    ast =
      Code.string_to_quoted!(
        """
        defmodule Example do
          #{imports}
          def #{name}(key, iv, data, aad) do
            #{body}
          end
        end
        """,
        columns: true
      )

    [fun] = Propagation.entries(ast, "example.ex")
    {:ok, expression} = fun.body

    Lexical.with_context(fun.scope, fn ->
      {call, bound} =
        case expression do
          {:__block__, _, [{:=, _, [{var, _, nil}, value]}, call]} when is_binary(value) ->
            {call, %{var => value}}

          call ->
            {call, %{}}
        end

      root =
        case call do
          {:|>, _, [_, node]} -> node
          node -> node
        end

      case Parse.calls_with_args(call, @api) do
        [{^root, :crypto_one_time_aead, [algorithm, _, iv, _, _ | mode]}]
        when algorithm in @algorithms and mode in [[true], [16, true]] ->
          value =
            case iv do
              {var, _, nil} -> Map.get(bound, var)
              other -> other
            end

          is_binary(value) and byte_size(value) == 12

        _ ->
          false
      end
    end)
  end
end
