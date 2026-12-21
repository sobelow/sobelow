defmodule Sobelow.Agent.Guidance do
  @moduledoc false

  alias Sobelow.Registry

  # Only trusted rule definitions supply text. Never fall back to a
  # finding's display type or variables, which can be project-derived.
  @doc "Find remediation guidance for a built-in or registered rule by name or ID."
  @spec lookup(String.t(), [map()]) :: {:ok, map()} | {:error, :unknown_rule}
  def lookup(key, custom) do
    case Enum.find(custom, &(key in [&1.id, &1.name])) do
      nil ->
        check = Registry.details(key)

        if check && check in Sobelow.finding_modules(),
          do: {:ok, describe(check.rule(), advice(check))},
          else: {:error, :unknown_rule}

      descriptor ->
        {:ok, describe(descriptor, %{guidance: :pack, remediation: descriptor.help.text})}
    end
  end

  defp describe(descriptor, advice) do
    fields =
      Map.merge(advice, %{
        name: descriptor.name,
        rule_id: descriptor.id,
        description: descriptor.shortDescription.text
      })

    truncated =
      Enum.any?(fields, fn {_, value} -> is_binary(value) and byte_size(value) > 1024 end)

    data =
      Map.new(fields, fn
        {key, value} when is_binary(value) and byte_size(value) > 1024 ->
          {key, prefix(value)}

        pair ->
          pair
      end)

    Map.put(data, :truncated, truncated)
  end

  defp prefix(text) do
    case :unicode.characters_to_binary(binary_part(text, 0, 1024)) do
      {:incomplete, prefix, _} -> prefix
      prefix -> prefix
    end
  end

  # Keep guidance separate from occurrence data and documentation that
  # includes instructions for suppressing a rule. Each entry gives a repair,
  # an inference limit and a test that checks behavior at the boundary.
  @advice %{
    Sobelow.XSS.SendResp => {
      "For plain text set a fixed text/plain content type on the connection before send_resp/3. Render HTML with an escaping template.",
      "An observed header applies to one connection. Later plugs or branches can change the final response.",
      "Use Plug.Test to check the status, final content type and literal body for text containing an ampersand."
    },
    Sobelow.XSS.ContentType => {
      "Select the response media type on the server. Use a fixed type or map supported formats to matching encoders.",
      "The header alone cannot establish that the body uses the selected encoding.",
      "Send an unsupported format and check that the action rejects it or returns the documented default type and matching body."
    },
    Sobelow.XSS.Raw => {
      "Render ordinary text with HEEx escaping. Remove raw/1 and avoid marking untrusted text as safe. For required rich HTML, review the sanitization policy.",
      "An assign can come from several callers. A template assignment alone does not establish request origin.",
      "Render a controller response or LiveView update with markup in a text field. Assert escaped text and no new HTML element."
    },
    Sobelow.XSS.HTML => {
      "Use Phoenix.Controller.text/2 for plain text or render HTML through HEEx with escaped assigns. Reserve html/2 for trusted HTML.",
      "A caller may already encode the value. Confirm the intended response format and check for double escaping.",
      "Send a title containing an ampersand and a less-than sign. Assert the media type and exactly one layer of escaping in HTML, or literal text for a plain response."
    },
    Sobelow.SQL.Query => {
      "Keep the SQL text fixed. Pass values in the parameter list to Ecto.Adapters.SQL.query/4 or Repo.query/3. Select dynamic identifiers from a fixed map.",
      "The checked argument is the SQL text. Placeholders bind values and cannot select column names.",
      "Run the query in the SQL sandbox with a value containing an apostrophe. Assert exact results and that an unsupported sort key is rejected."
    },
    Sobelow.SQL.Stream => {
      "Use Ecto.Adapters.SQL.stream with fixed SQL and separate bound parameters. Map requested ordering to approved expressions.",
      "Stream construction may defer execution. Inspect the actual query and transaction where rows are consumed.",
      "Enumerate the stream inside a test transaction with an apostrophe in a filter value. Assert the exact expected rows across batches."
    },
    Sobelow.Traversal.SendFile => {
      "Pass send_file a server-selected path after authorizing the requested file ID. Keep served files in a controlled directory.",
      "Plug can send file ranges. A valid range says nothing about who may read the underlying file.",
      "Use a temporary file and two users. Assert the owner receives the intended bytes and a different user receives no file content."
    },
    Sobelow.Traversal.FileModule => {
      "Map an authorized document ID to a server-owned path. Check both source and destination on copy operations.",
      "A path check cannot establish authorization or the final target of a symbolic link.",
      "Exercise the Phoenix action with an allowed ID and an unknown or unauthorized ID. Assert that only the authorized file is served."
    },
    Sobelow.Traversal.SendDownload => {
      "Resolve the download ID against records the current user may access. Supply a server-owned path to send_download and choose the display name separately.",
      "A download filename or attachment header does not restrict the source path.",
      "Check the download name and body for an allowed record and assert that an unknown record yields no attachment."
    },
    Sobelow.RCE.EEx => {
      "Use a fixed EEx template and pass external values only as data. Select any template files from an approved list.",
      "Template source, its filename and assigned values have different trust requirements. Escaping output alone cannot protect template evaluation.",
      "Render an allowed template with punctuation in an assign and reject an unknown template name before rendering."
    },
    Sobelow.RCE.CodeModule => {
      "Replace Code.eval calls on external data with a parser for the required data format or an explicit dispatch table.",
      "Parsing into quoted Elixir does not establish that the expression is safe to evaluate.",
      "Check that a supported operation returns its documented result and an unknown operation returns a validation error."
    },
    Sobelow.RCE.File => {
      "Remove runtime script evaluation from the input path. Select trusted release resources with fixed keys or use a data-only format.",
      "Both a filename and the search directories can determine which file is evaluated.",
      "Test a supported resource key and assert that an unrecognized key fails before the script loader is called."
    },
    Sobelow.RCE.Compile => {
      "Compile reviewed modules during the build and select approved implementations by key at runtime.",
      "Check source, quoted forms and load paths independently. A diagnostic filename may be separate from the compiled input.",
      "Use a test loader to verify that only the packaged implementation is selected and unknown names never trigger compilation."
    },
    Sobelow.Misc.BinToTerm => {
      "Prefer a bounded data format with an explicit schema. If ETF is required, authenticate and bound it before decoding with Plug.Crypto.non_executable_binary_to_term and the safe option. Validate the result.",
      "The safe option limits new atoms but still allows executable terms. A decoder check alone cannot prove trust, size limits or later use.",
      "Round-trip a small, valid message. Assert that unauthenticated data, an unsupported shape and a message beyond a small test budget are rejected."
    },
    Sobelow.Config.CSRF => {
      "Use protect_from_forgery in the Phoenix browser pipeline for session-backed forms. Send the token with state-changing requests.",
      "The router cannot show every credential source. Review separate API and browser authentication paths.",
      "Submit the same form with a valid token and with no token. Only the valid request should update the record."
    },
    Sobelow.Config.CSRFRoute => {
      "Give GET a read-only action. Put changes behind a distinct protected POST, PATCH, PUT or DELETE action.",
      "Sharing an action across verbs does not establish which branch performs a write.",
      "Assert GET leaves the record unchanged and an authorized write with a valid token changes it once."
    },
    Sobelow.Config.Headers => {
      "Apply put_secure_browser_headers to browser responses and review any custom header overrides.",
      "A router plug may be supplemented or overridden by the endpoint or proxy.",
      "Exercise a normal page and an error response. Check the final frame and content-type protections required by the application."
    },
    Sobelow.Config.CSP => {
      "Set a Content-Security-Policy header for browser pages that permits only needed resources. Test the policy before enforcing it.",
      "Finding a header cannot establish whether its directives fit the page or whether it is only in report mode.",
      "Check the enforced response header and load a representative page in a browser test. Verify required resources work under the policy."
    },
    Sobelow.Config.Secrets => {
      "Load production secrets at runtime from a protected provider. If a live value was committed, follow the incident process to rotate it and retire the old value.",
      "Static text may be a placeholder. Determine exposure without copying the value into logs, prompts or reviews.",
      "Boot with a disposable secret and then without it. Assert safe failure for missing configuration and no secret value in captured output."
    },
    Sobelow.Config.HTTPS => {
      "Enable HTTPS on the endpoint or a trusted proxy and configure Phoenix force_ssl. Trust forwarded scheme information only from the intended proxy.",
      "Production routing and TLS termination can be configured outside the scanned files.",
      "Check that a plain HTTP request redirects to the intended HTTPS host and a secure request completes without a redirect loop."
    },
    Sobelow.Config.HSTS => {
      "Set an appropriate HSTS policy on HTTPS responses through Plug.SSL or the trusted edge. Verify subdomain coverage before expanding scope.",
      "Static config may differ from the policy the browser receives after proxy processing.",
      "Request a secure page through the deployment test stack and assert the expected Strict-Transport-Security lifetime and scope."
    },
    Sobelow.Config.CSWH => {
      "Enable Phoenix socket origin checks and allow only the expected origins. Authenticate the socket separately.",
      "Origin checks restrict browser connections. They cannot establish the identity or permissions of a client.",
      "Connect through the endpoint from an approved origin and a disallowed test origin. Only the approved, authenticated connection should join."
    },
    Sobelow.Config.TLSVerify => {
      "Enable peer verification, configure a trusted CA set and check the intended service hostname in the TLS client.",
      "Certificate chain validation alone may not check the expected hostname. Inspect the client adapter and runtime settings.",
      "Use a local test CA. Assert the intended peer succeeds and a different hostname or untrusted chain fails."
    },
    Sobelow.Config.WeakTLS => {
      "Remove obsolete protocols from the negotiated versions. Prefer TLS 1.3 or 1.2 for TLS endpoints and review DTLS settings separately.",
      "An explicit version list may be overridden at runtime. Client and server policies both affect negotiation.",
      "Check the configured version floor and the protocol negotiated by an integration test with a supported peer."
    },
    Sobelow.CI.System => {
      "Prefer an Elixir API. For required external programs, use System.cmd with a fixed executable and individually validated arguments. Avoid shell evaluation.",
      "The rule inspects the command. A fixed program can still interpret arguments as options.",
      "Stub the process adapter. Check the exact argument list for an allowed operation and assert that unknown operations never start a program."
    },
    Sobelow.CI.OS => {
      "Replace shell command construction with a library call or a fixed program invoked without a shell.",
      "A trusted prefix says little about the rest of a dynamically assembled command.",
      "Use an adapter double. Assert that punctuation in a permitted label is passed as one data value and invalid labels are rejected."
    },
    Sobelow.DOS.StringToAtom => {
      "Keep input as strings or look it up in a fixed map of allowed atom values. Reject unknown keys.",
      "String.to_existing_atom can still select unrelated atoms already present in the VM.",
      "Exercise a valid key and an unknown key. Assert a known atom for the first and a controlled validation error for the second."
    },
    Sobelow.DOS.ListToAtom => {
      "Keep external charlists as data. Convert to a validated string key and look up only the permitted atoms.",
      "An upper bound on charlist length alone cannot bound the total number of distinct atoms.",
      "Test a permitted charlist, an unknown name and malformed character data. Only the permitted value should select an atom."
    },
    Sobelow.DOS.BinToAtom => {
      "Keep binary identifiers as binaries and translate only a small fixed set of names to atoms.",
      "An encoding option controls decoding. It does not cap the number of created atoms.",
      "Check that a known binary maps to the intended tag and an unknown binary is rejected or kept as data."
    },
    Sobelow.DOS.DecodeAtoms => {
      "Keep decoded JSON and YAML keys as strings. Convert only fields from a known schema after decoding.",
      "Decoder options can affect nested keys. Existing atom conversion alone cannot enforce an application schema.",
      "Decode a record with an unexpected nested key. Assert that the key stays a string or the record is rejected."
    },
    Sobelow.DOS.Consult => {
      "Use a bounded data format with string keys for external files. Reserve Erlang term files for trusted deployment assets.",
      "Both the filename and search path can select a file. Parsing term syntax can create atoms before schema validation.",
      "Check an allowed configuration file and verify that an unknown file ID is rejected before the term reader runs."
    },
    Sobelow.DOS.ModuleConcat => {
      "Map external names to an explicit set of modules and expose only intended operations.",
      "Module.safe_concat restricts atom creation but cannot decide which existing modules the caller may use.",
      "Check that a supported name selects the expected module and another existing module outside the list is refused."
    },
    Sobelow.DOS.Zip => {
      "Use bounded extraction with limits on actual bytes per entry, cumulative output and entry count. Stop before writing beyond a limit.",
      "ZIP metadata and compressed sizes cannot prove the expanded size. Inspect the extraction library and destination separately.",
      "Use a tiny archive and a small test budget. Accept a file at the limit, reject one just over it and remove partial output."
    },
    Sobelow.DOS.Decompression => {
      "Read bounded output chunks and count actual expanded bytes across the stream. Stop at the configured output budget and release the decoder.",
      "Limiting compressed input or measuring a complete result after expansion cannot bound peak allocation.",
      "Use short known strings and a very small byte budget. Check the exact boundary and verify cleanup on early stop."
    },
    Sobelow.DOS.Tar => {
      "Limit TAR entry count and actual bytes during extraction. Keep output in a dedicated directory and restrict permitted entry types and paths.",
      "The archive path or handle does not establish the size or destination of its contents.",
      "Use small regular files in a test TAR. Set a cumulative limit below their total and assert a controlled stop and clean destination."
    },
    Sobelow.DOS.XML => {
      "Disable entity expansion and external resource access when parsing untrusted XML. Limit document size and parser resources.",
      "The rule sees explicit options. Parser versions, defaults and callbacks can change effective behavior.",
      "Parse an ordinary document and check that the configured policy rejects disallowed declarations without accessing external resources."
    },
    Sobelow.DOS.CompressedFile => {
      "Replace whole-file reads on compressed handles with bounded binary reads. Track expanded bytes across reads and close on all exits.",
      "A small on-disk size or compressed_one mode gives no bound on expanded output.",
      "Read a small compressed fixture with a budget just below its expanded size. Assert a controlled error and a closed handle."
    },
    Sobelow.DOS.Regex => {
      "Use plain string search for literal input or apply Regex.escape before composing a pattern. Limit input size and select complex patterns from a fixed set.",
      "Dynamic compilation alone cannot establish the cost of a later match or the trust level of the pattern.",
      "Search for a literal containing punctuation such as a.b and assert it matches only the intended text. Reject oversized requests."
    },
    Sobelow.Crypto.WeakHash => {
      "For security-sensitive digests use a supported collision-resistant hash such as SHA-256. Use a dedicated password hashing scheme for passwords.",
      "The algorithm alone cannot distinguish a cache checksum from an integrity or password requirement.",
      "Check a published digest test vector and verify that stored records are migrated or read under an explicit version policy."
    },
    Sobelow.Crypto.WeakCipher => {
      "Use a maintained authenticated encryption API with an approved algorithm and nonce management. Plan a versioned migration for existing data.",
      "The selected cipher alone cannot establish separate authentication, key handling or whether this path only reads older records.",
      "Round-trip a test record and assert authentication fails when its tag changes. Exercise the documented migration path separately."
    },
    Sobelow.Crypto.WeakSignature => {
      "Select a supported signature scheme and compatible digest for new signatures. Restrict any historical verification to its documented scope.",
      "Signing and reading old signatures can have different requirements. Confirm the negotiated protocol and key type.",
      "Sign and verify a known message with test keys. Assert changed data is rejected and new signatures follow the approved algorithm policy."
    },
    Sobelow.Vuln.PlugNull => {
      "Upgrade Plug to a supported release containing the path handling fix. Check the resolved version and rebuild the deployed artifact.",
      "A dependency version alone cannot show which routes use Plug file handling or what is running in production.",
      "Run the static asset route tests. Verify a known public file is served and invalid paths return no file bytes."
    },
    Sobelow.Vuln.CookieRCE => {
      "Upgrade Plug to a supported release with the cookie serialization fix. Review session signing, encryption and migration settings.",
      "A version match cannot establish the deployed serializer or the validity of previously issued sessions.",
      "Round-trip a new signed session with test keys and verify an invalid cookie is discarded without restoring a session."
    },
    Sobelow.Vuln.HeaderInject => {
      "Update Plug to a supported release with the header validation fix and review how response headers are constructed.",
      "Version metadata cannot determine whether application input controls a header or which adapter is deployed.",
      "Check the intended response headers for an ordinary request and confirm invalid header values are rejected by the application."
    },
    Sobelow.Vuln.Redirect => {
      "Upgrade Phoenix to a supported release with the redirect fix. Prefer internally generated routes for local navigation.",
      "The dependency version does not identify the redirects that accept an external destination.",
      "Check that an approved local destination works and an unapproved external destination is rejected or falls back locally."
    },
    Sobelow.Vuln.Coherence => {
      "Upgrade or replace the affected Coherence integration and restrict account changesets to permitted fields.",
      "Dependency detection cannot determine whether custom controllers or changesets apply separate authorization.",
      "Update an ordinary profile as a standard user. Assert editable fields change while the stored role and permissions stay fixed."
    },
    Sobelow.Vuln.Ecto => {
      "Upgrade Ecto to a supported release with the nil comparison protection. Require nonempty lookup inputs and use is_nil only for deliberate null queries.",
      "The resolved version cannot establish the nullability or intent of a particular query.",
      "Exercise a valid lookup and a missing identifier in the SQL sandbox. The missing identifier must never select an unrelated row."
    }
  }

  defp advice(check) do
    case Map.fetch(@advice, check) do
      {:ok, {remediation, limitations, regression_test}} ->
        %{
          guidance: :specific,
          remediation: remediation,
          limitations: limitations,
          regression_test: regression_test
        }

      :error ->
        %{
          guidance: :general,
          remediation: "Inspect the operation and its inputs in the trusted rule documentation.",
          limitations: "Review runtime checks and dynamic dispatch separately.",
          regression_test:
            "Exercise expected behavior and a rejected input at the application boundary."
        }
    end
  end
end
