defmodule Sobelow.Verification do
  @moduledoc """
  Offline task verification for a trusted host. Capture the actual working
  tree before a task, run a fresh scan at completion and recheck the inputs
  at handoff. Keep this state private. Only a `:pass` allows auto-completion.

      {:ok, task} = Sobelow.Verification.start(root: project, exit: :high)
      # Run the task using the host's usual tools.
      result = Sobelow.Verification.finish(task)
      Sobelow.Verification.confirm(task, result) |> Sobelow.Verification.summary()

  Supply an explicit root and optional `Sobelow.Request` settings. Use an
  absolute, operator-owned baseline outside the workspace. Defaults include
  strict coverage and auditing inline and historical skips. A task requires
  fresh, unfiltered scans without explicit file exclusions. The optional
  `:new_finding_threshold` (default `:low`) applies only to new findings
  without a trace or suppression. Changes to evidence always need review.

  Never pass options from an agent or scanned repository. Stop writers before
  handoff. The host owns isolation and must invalidate a result on later edits.
  """

  alias Sobelow.{Comparison, Request}
  alias Sobelow.Verification.{Capture, Feedback, Result}

  @derive {Inspect, only: []}
  defstruct [:request, :initial, :threshold, :binding]
  @opaque t :: %__MODULE__{}

  @doc "Capture the starting state. An invalid start returns an inconclusive result."
  @spec start(keyword()) :: {:ok, t()} | {:error, Result.t()}
  def start(opts) do
    with {:ok, request, threshold} <- settings(opts),
         {:ok, first} <- Capture.scan(request) do
      {:ok,
       %__MODULE__{
         request: request,
         initial: first,
         threshold: threshold,
         binding: {make_ref(), request, threshold}
       }}
    end
  end

  @doc false
  @spec initial(term()) :: Capture.t() | nil
  def initial(%__MODULE__{initial: initial}), do: initial
  def initial(_), do: nil

  @doc false
  @spec settings(keyword()) :: {:ok, Request.t(), Request.level()} | {:error, Result.t()}
  def settings(opts) do
    true = Keyword.keyword?(opts) and length(opts) == length(Enum.uniq(Keyword.keys(opts)))
    {threshold, options} = Keyword.pop(opts, :new_finding_threshold, :low)

    request =
      options
      |> Keyword.put_new(:skip, true)
      |> Keyword.put_new(:strict, true)
      |> Request.validate!()

    root = Path.expand(Keyword.fetch!(options, :root))

    cond do
      threshold not in [:low, :medium, :high] -> error(:invalid_policy)
      request.threshold != :low -> error(:filtered_report)
      request.ignore_files != [] -> error(:excluded_inputs)
      request.snapshot != false or request.incremental != false -> error(:expected_fresh_scan)
      not trusted?(request.baseline, root) -> error(:untrusted_baseline)
      true -> {:ok, %{request | root: root}, threshold}
    end
  rescue
    _ -> error(:invalid_request)
  end

  defp trusted?(nil, _), do: true

  defp trusted?(path, root) do
    Path.type(path) == :absolute and
      Path.type(Path.relative_to(Path.expand(path), root)) == :absolute
  end

  @doc """
  Run a host callback between mandatory scans. A one-argument callback
  receives the task so that interactive tools can share the same start.
  A zero-argument callback works for tasks without tools.

  Returns `{:ok, value, result}` on a successful start. Check the callback's
  value separately from the scan decision. If the callback raises, the final
  scan still runs and the exception propagates. A failed start skips the callback.
  """
  @spec run(keyword(), (-> value) | (t() -> value)) ::
          {:ok, value, Result.t()} | {:error, Result.t()}
        when value: term()
  def run(opts, work) when is_function(work, 0), do: run(opts, fn _ -> work.() end)

  def run(opts, work) when is_function(work, 1) do
    with {:ok, task} <- start(opts) do
      value = invoke(work, task)
      {:ok, value, finish(task)}
    end
  end

  defp invoke(work, task) do
    work.(task)
  catch
    kind, reason ->
      finish(task)
      :erlang.raise(kind, reason, __STACKTRACE__)
  end

  @doc "Run the mandatory completion scan, independent of any agent requests."
  @spec finish(t()) :: Result.t()
  def finish(task) do
    case refresh(task) do
      {:ok, scan} -> evaluate(task, scan)
      {:error, result} -> result
    end
  end

  @doc false
  @spec refresh(t()) :: {:ok, Capture.t()} | {:error, Result.t()}
  def refresh(task) do
    with {:ok, request} <- settings_for(task), do: Capture.scan(request)
  end

  # Only the read-only feedback loop can supply a previous incremental cache.
  @doc false
  @spec feedback(t(), Feedback.cache(), non_neg_integer()) :: Feedback.result()
  def feedback(task, cache, limit) do
    with {:ok, request} <- settings_for(task) do
      Feedback.scan(request, elem(task.binding, 0), cache, limit)
    end
  end

  defp settings_for(%__MODULE__{binding: {_, opts, policy}, request: opts, threshold: policy}),
    do: {:ok, opts}

  defp settings_for(_), do: error(:policy_changed)

  @doc false
  @spec evaluate(t(), Capture.t()) :: Result.t()
  def evaluate(task, current) do
    before = task.initial

    with true <- before.build == current.build,
         {:ok, diff} <- Comparison.diff(before.data, current.data) do
      policy = advisory(task, diff, current.skips)

      %Result{
        decision: policy.decision,
        reasons: policy.reasons,
        comparison: diff,
        coverage: :complete,
        ci_exit: current.data.ci_exit,
        diagnostics: current.diagnostics,
        reviews: current.data.reviews,
        proof: {task.binding, current}
      }
    else
      false -> Result.inconclusive(:build_changed)
      {:error, reason} -> Result.inconclusive(reason, current)
    end
  end

  # Evaluate the entire comparison before filtering or paging for a tool.
  # Only comparisons from the task's own start may use this policy.
  @doc false
  @spec advisory(t(), map(), map()) :: %{
          advisory: true,
          decision: :pass | :needs_review,
          reasons: [atom()]
        }
  def advisory(task, diff, current_skips) do
    reasons = reasons(diff, task.threshold, task.initial.skips != current_skips)
    decision = if reasons == [], do: :pass, else: :needs_review
    %{advisory: true, decision: decision, reasons: reasons}
  end

  defp reasons(diff, threshold, skips_changed?) do
    expired = diff.reviews.after.expired -- diff.reviews.before.expired

    skips = if skips_changed?, do: [:skip_file_changed], else: []
    expiry = if expired == [], do: [], else: [:review_expired]

    (skips ++ expiry ++ Enum.flat_map(diff.changes, &review(&1, threshold)))
    |> Enum.uniq()
    |> Enum.sort()
  end

  defp review(%{kind: :new, reasons: [:new], after: %{path_digest: nil} = row}, threshold) do
    case {row.confidence, threshold} do
      {"low", level} when level in [:medium, :high] -> []
      {"medium", :high} -> []
      _ -> [:new]
    end
  end

  defp review(change, _), do: change.reasons

  @doc """
  Check that this decision still describes the same task, policy and inputs.
  Call at the point of use if the host retained a completion result.
  """
  @spec confirm(t(), Result.t()) :: Result.t()
  def confirm(
        %__MODULE__{binding: {ref, request, threshold}, request: request, threshold: threshold} =
          task,
        %Result{proof: {{ref, request, threshold}, scan}}
      ) do
    if Capture.current?(request, scan),
      do: evaluate(task, scan),
      else: Result.inconclusive(:stale_scan)
  end

  def confirm(_, %Result{decision: :inconclusive} = result), do: result
  def confirm(_, _), do: Result.inconclusive(:wrong_task)

  @doc "A bounded, JSON-ready summary suitable for a task completion hook."
  @spec summary(Result.t()) :: map()
  defdelegate summary(result), to: Result

  defp error(reason), do: {:error, Result.inconclusive(reason)}
end
