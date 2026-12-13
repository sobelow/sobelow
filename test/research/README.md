# What the proposed checks can establish

These are tests of candidate evidence, separate from the shipped rules.
Run `MIX_ENV=test mix test test/research`. The tests parse small examples as
data and use Sobelow's scoped call resolution, effective arguments, values
and project index. They emit no findings. The counts describe the cases
below. They do not estimate prevalence or precision on applications.

## Client-selected records and subscriptions · #81

**Decision. Keep both as review guidance.** Both patterns survived every
repair that left the selection in place.

[The experiment](live_selection_test.exs) labels the first argument of
`mount/3` and `handle_params/3` in a LiveView, and the second argument of
`handle_event/3` in a LiveView or LiveComponent. It follows patterns and
straight-line assignments inside that callback. The fixture declares which
modules denote its Ecto repo and schemas. Resolution needs the actual alias
target. A name ending in `Repo` alone is insufficient.

| Evidence | Initial matches | After membership check | Intentionally public |
| --- | ---: | ---: | ---: |
| Bare schema and client value at argument 2 of `get/2` or `get!/2` | 2/2 | 2/2 | 1/1 |
| Client value selects argument 2 of `Phoenix.PubSub.subscribe/2,3` | 2/2 | 2/2 | 1/1 |

Each repair calls the tested membership check on the **same** selected ID
before the operation. It raises for a denied ID. An actor-scoped query,
server-selected key, constant topic and selectors obtained from an opaque
application context do not match. The tests also vary aliases, pipes,
interpolation, parameter spelling and an unrelated helper. The probe
cannot infer the meaning of a context function, prove enforcement in
another layer, or infer whether public access is intended.

A useful review question for a record is “`params["id"]` selects the
primary key in `Store.get/2`. Where does this actor gain access to that
record?” For a subscription, ask “The event's `id` selects the topic.
May this socket receive updates for it, including after access changes?”
Neither observation establishes a missing check. See the [LiveView security
model](https://hexdocs.pm/phoenix_live_view/security-model.html),
[Ecto lookup contract](https://hexdocs.pm/ecto/Ecto.Repo.html#get/3) and
[PubSub subscription contract](https://hexdocs.pm/phoenix_pubsub/Phoenix.PubSub.html#subscribe/3).

## Schema growth and external parameters · #82

**Decision. Require evidence of unchanged external input for any future
advisory.** [The 15 cases](cast_fields_test.exs) separate the structure of
the permitted list from evidence about the second effective argument of
`Ecto.Changeset.cast/3,4`. The first condition is a known schema's
`__schema__(:fields)` directly or via a local binding. The second requires
the controller's request label to reach that exact call through a project
helper, still representing the original parameters.

| Cases | Count | Reflection alone | With unchanged request |
| --- | ---: | ---: | ---: |
| Direct, imported pipe, alias with binding and options | 3 | 3 | 3 |
| Fixed `Map.take/2` and server-built map | 2 | 2 | 0 |
| Unknown wrapper and caller of unknown provenance | 2 | 2 | 0 |
| Literal and attribute allowlists | 2 | 0 | 0 |
| Subtraction, virtual fields, wrong owners, rebinding and capture | 6 | 0 | 0 |

Two of seven broad matches have a known input restriction. Two more have
insufficient evidence. An opaque transformation could still forward the
whole map. Record those as unknown. Evaluate “all fields except a few”
separately because the exceptions may matter to the operation.

Run `elixir test/fixtures/research/ecto_growth.exs` on a current runtime for
an optional, database-free control using Ecto 3.15.0 via `Mix.install`.
Adding `timezone` to the schema changes the accepted keys from
`[:display_name]` to `[:display_name, :timezone]` with reflection. Both
fixed-key controls keep only `:display_name`. See [schema
reflection](https://hexdocs.pm/ecto/Ecto.Schema.html#module-reflection) and
[casting external data](https://hexdocs.pm/ecto/Ecto.Changeset.html#cast/4).

A future advisory could say “Adding a new persisted field to this schema
can let unchanged request parameters set it here. Permit only the fields
this operation needs.” This explains the change in writable fields without
guessing their sensitivity. Review real application intent before choosing
a confidence or a default.

## Fixed GCM parameter at an encryption call · #79

**Decision. Retain a design probe.** [The experiment](gcm_parameter_test.exs)
selects one pattern. The third effective argument is a 12-byte binary
literal, directly or through a single immediately preceding assignment.
The algorithm must be literal `:aes_128_gcm`, `:aes_192_gcm` or
`:aes_256_gcm`. The call must be the result expression, resolved to
`:crypto.crypto_one_time_aead`, including explicit Erlang imports or a pipe.
The six-argument form ends in `true`. The seven-argument probe accepts
only a literal tag length of 16 bytes and `true`. Other tag lengths remain outside this experiment.

The review question is whether separate encryptions can reuse this nonce
under one key. [RFC 5116 section 5.1.1](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.1.1)
describes the consequence for GCM. The source proves a fixed argument.
Confidence in reuse remains unknown. Both a deterministic test vector
and a fresh-key control still match. Consequently there is no default
finding or confidence grade. A separately reviewed advisory would need
its own identifier and evaluation on representative applications.

| API and tested boundary | Contract and limitations |
| --- | --- |
| [OTP 24 AEAD API](https://github.com/erlang/otp/blob/OTP-24.3.4.17/lib/crypto/src/crypto.erl#L860-L909), `/6,7` | Argument 3 is the IV. The final flag chooses encryption or decryption. The probe checks these exports on the OTP 24–29 matrix. Actual cipher availability also depends on the [crypto backend](https://www.erlang.org/doc/apps/crypto/algorithm_details.html). |
| [Plug.Crypto 2.2.1](https://github.com/elixir-plug/plug_crypto/blob/v2.2.1/lib/plug/crypto.ex#L100-L158), `secure_compare/2` | Compares binaries with an equal-size check first. Different lengths return `false`. It can fall back to a library implementation. |
| [Plug.Crypto 2.2.1](https://hexdocs.pm/plug_crypto/Plug.Crypto.html#masked_compare/3), `masked_compare/3` | The right token is masked. The third argument is its mask. Unequal lengths return `false`. This version has no `masked_compare/2`. |
| [OTP 25 and later](https://www.erlang.org/patches/otp-25.0), [`:crypto.hash_equals/2`](https://www.erlang.org/doc/apps/crypto/crypto.html#hash_equals/2) | Equal-sized binaries produce a boolean. Unequal lengths raise `badarg` (`ArgumentError` in Elixir). Unavailable on OTP 24. The matrix checks equal, unequal and different-sized inputs where available. |

The comparison contracts do not conceal input length. A source-only
review cannot establish an observable timing channel. The examples leave
MAC-dependent branches, public checksums and plain equality unclassified.
A helper name supplies no evidence about its implementation.

The probe abstains on captures, deferred execution, wrappers, rebindings,
ambiguous control flow, computed or bitstring IVs, decryption and other
algorithms. Some real fixed values will be missed. CBC, CTR, CCM and
synthetic-IV modes need separate policies. The negative controls include
sampling, password KDF use and preprocessing before a KDF. Generator
state, password storage intent, work factors, authentication options and
tag truncation require their own evidence. Renaming functions, variables
or map fields has no effect.

Existing checks keep their scopes. `Crypto.WeakCipher` looks at algorithm
selection in other APIs, `WeakHash` and `WeakSignature` look at digests,
and `Config.TLSVerify` covers certificate verification. None of their
identifiers, output or fingerprints are repurposed by these experiments.
