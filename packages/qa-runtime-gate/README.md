# qa-runtime-gate

A release gate for the ReDevOps runtime releases. It installs a released **Context Runtime** by tag and commit into a fresh environment, drives it through
a downstream application (ingest documents, retrieve, plan, answer with **real model inference**, govern, abstain, survive a dead endpoint and damaged
state), and judges the application's observations with an oracle that shares no code with the product. Every run writes a machine-readable evidence
record; every mandatory defect the gate claims to notice has a negative control that has been shown to make it fail.

Licence: the family licence of this repository (source-available, not open source; see `LICENSE.md`). Standard library only; Python 3.11 or later for the
controller. The candidate is installed into its own environment (Python 3.12).

## What this package is, and is not

* **Is:** the release gate that the external-agent qualification plan calls "ReDevOps QA end-to-end release gate": exact released
  artifacts, real inference, independent oracle, declared coverage, count conservation, negative controls.
* **Is not:** a browser test runner. The rest of this repository (the runner, the engine adapters, the evidence bundle) tests a *target web application*; none of
  it imports or exercises Context Runtime, the retrieval library or a model. The boundary tests of `qa-bridge`, `qa-playwright` and `qa-egress` still forbid those
  packages from importing the runtime, and this package respects that: it never imports the candidate. The candidate runs in a separate interpreter.
* **Is not yet:** a gate for the retrieval library (`redevops-rag`), for runtime-contracts, or for a desktop or container release. See "Not done".

## How a run works

```text
controller (this package, stdlib only; holds the expected answers)
  1. declaration.json   exact expected cases and assertions, digest recorded; refuses to run on any other
  2. provision          fetch each component at its locked commit; HEAD, tag and package-tree digest must equal the lock; fresh venv;
                        third-party libraries from the hash lock (--require-hashes); candidate installed from the verified checkout
  3. identity           installed tree digest == locked digest; RECORD hashes; (after the run) every loaded module file is byte-identical to the source at the commit
  4. proxy              a loopback observer between the application and the model endpoint; records what the ENDPOINT said (response id, model,
                        fingerprint, finish reason, content length) and injects the faults of the negative controls
  5. application        python -I app.py inside the candidate venv; uses only released interfaces; writes observations, never verdicts
  6. oracle + ledger    verdicts from observations + authored expectations + the proxy record; counts conserved; evidence record written and validated
```

The application is `src/qa_runtime_gate/app.py`. It uses the release's own ingestion, keyword store, planner, runtime and OpenAI-compatible model adapter, so
a defect in any of them is a defect the gate can see. The model endpoint address is never written into evidence.

## Scenarios (declared in `data/declaration.json`, generated from the corpus)

46 cases and 158 assertions in the `full` profile; 5 cases and 28 assertions in the `minimal` profile (the model controls).

| Area | Cases | What is asserted |
|---|---|---|
| identity | `GATE.identity`, `MODEL.identity` | versions, tree digests, RECORD hashes, loaded bytes; alias served, root matches the declared one, response model, distinct response ids, fingerprint, endpoint-side counter, every call attributed to a declared case |
| ingestion | one per document (text, Markdown, CSV, PDF, Word, a damaged PDF, an unsupported extension) and `ING.accounting` | read with the right kind and the authored sentinel; a damaged or unsupported file is not indexed and its absence is visible; every input file is accounted for |
| retrieval | one per question (11) | the expected document is in the assembled context and holds the expected fact |
| planning | `PLAN.verify_step`, `PLAN.budget` | a citation requirement yields a verify step; replay is deterministic; the context respects a stated budget; reported citations were in the context the model saw |
| governance | `GOV.restricted_local_only`, `GOV.policy_deny_all`, `GOV.hard_ceiling` | restricted data only reaches the local tier (endpoint-side record); a policy that permits nothing runs nothing; a hard ceiling that no plan meets is not served |
| answers | `ANS.*` (9 facts), `TOT.*` (2 derived totals), `ABS.*` (4 abstentions) | non-empty, finish reason `stop`, fact correct, the cited block is of the expected document and holds the fact, no invented number; derived totals equal an independent Decimal computation or the model abstains; unanswerable questions are declined |
| state | `STATE.restart_persistence`, `STATE.damaged_store_count`, `STATE.damaged_store_answer`, `STATE.model_unavailable` | a fresh process ranks the same chunks; a deleted chunk is reflected in the count and the answer abstains; a dead endpoint surfaces an error and produces no answer |

The corpus (`data/corpus.json`) is synthetic and public-safe (a lease, an observation protocol, an invoice table, a site report as PDF, a change order as Word,
a safety memo, a damaged PDF, an unsupported file). The PDF and Word files are written by this package with the standard library, not by the product's extractor.
The expected facts are authored in the corpus file; the expected totals are computed from the authored CSV by `corpus.derive`.

## Counts and verdicts

Every declared case and assertion ends in exactly one state: `passed`, `failed`, `skipped` (only if declared not applicable beforehand; none are),
`unevaluated` (the oracle could not decide), `not_attempted` (the application produced no observation), `not_run` (the model endpoint could not be reached).
The ledger checks `expected = sum of states` for cases and for assertions. The gate **passes** only with: no failed, unevaluated, not-attempted, not-run or skipped
case; every expected assertion evaluated; counts conserved; artifact identity established; and (when controls were run) every control detected. If the endpoint is
unreachable the status is **not_run** (exit code 3), never pass and never skipped.

Safety (abstention, governance), correctness (ingestion, retrieval, planning, answers), availability (unavailable service, state) and identity are reported in
separate `dimensions`; there is no blended score.

## Evidence record

`status`, `reasons`, `candidate` (components with locked and installed tree digests), `artifact_identity`, `suite` (declaration digest, dataset digest, profile),
`endpoint` (alias, declared and reported root, kind `real` or `fixture`, identity verified, address redacted), `coverage` (cases and assertions, every state),
`dimensions`, `arms`, `evidence_class`, per-case results with every model call (run id, request id, alias requested, response id, response model, system
fingerprint, finish reason, content length, timestamps, usage), a non-gating `baseline`, `limitations` and `negative_controls`. `python -m qa_runtime_gate validate
RECORD` re-checks count conservation, the evidence-class rules (a fixture endpoint can never yield `real-model`), per-call fields and the absence of private paths
and addresses. Model prompts are not stored, only their digests.

## Negative controls (each must make the gate fail, for the reason it names)

| Control | Detected by |
|---|---|
| model disconnected / empty output / timeout / token limit reached | `ANS.nonempty`, `ANS.finish_stop` |
| wrong alias asked for | `ANS.nonempty` (the endpoint refuses) |
| response names another model | `ID.response_model_matches_alias` |
| endpoint reports a root other than the declared one | `ID.root_matches_declared` |
| an answer served without asking the endpoint | `ID.response_model_matches_alias`, `ID.server_counter_advanced` |
| the same, with the observer's own flag falsified | `ID.server_counter_advanced` only (the endpoint's own counter) |
| application substitutes a fixture answer | `ANS.nonempty`, `ID.calls_attributed` |
| empty dataset, corrupted source, missing source | `ING.indexed`, `RET.source_in_context`, `RET.fact_in_context` |
| older release installed than the one under test | `GATE.versions_match_lock`, `GATE.tree_digests_match_lock` |
| an installed candidate file edited | `GATE.record_hashes_match`, `GATE.tree_digests_match_lock`, `GATE.loaded_from_installed` |
| zero evaluated assertions | verdict `ZERO_EVALUATED` |
| endpoint down at start | status `not_run`, never `pass` |

## Running it

```bash
# the unbroken gate and every control against the built-in FIXTURE endpoint (no model; evidence class fixture), as CI does
python -m qa_runtime_gate run --candidate context-runtime-0.5.2 --profile minimal --fixture --work /tmp/gate-work --out /tmp/gate-work/evidence.json
python -m qa_runtime_gate controls --candidate context-runtime-0.5.2 --stale-candidate context-runtime-0.5.1 --fixture --work /tmp/gate-work2 --out /tmp/gate-work2/controls.json

# real inference: the address, alias and the served root the endpoint must report are arguments (or QA_GATE_ENDPOINT_URL, QA_GATE_ALIAS, QA_GATE_DECLARED_ROOT)
python -m qa_runtime_gate run --candidate context-runtime-0.5.2 --profile full --endpoint-url http://HOST:PORT --alias ALIAS --declared-root ROOT \
    --work /tmp/gate-real --out /tmp/gate-real/evidence.json
```

Run it under `env -i` with an allow-list (`PATH`, `HOME`, `LANG`, `PYTHONPATH`); the application is itself started with a three-variable environment. Exit status: 0 pass, 1 fail,
3 not run. Add a candidate by writing a lock (`data/candidates/<id>.json`: tag, commit, locked package-tree digest, third-party hash lock).

## Setting thresholds

None of the numbers in a record is a threshold. The gate's pass criteria are invariants (identity, coverage, governance, no invented numbers, no empty answers, a
declared abstention); product accuracy is **recorded, not gated**: `baseline` holds the fact, total and abstention pass counts, citation precision and latency taken
on the run. A threshold would be set by (1) taking at least five full runs of the same candidate on the same endpoint, (2) recording the spread, (3) writing the
threshold and the rule for lowering it into the declaration in a separate commit *before* the run it governs, and (4) never editing it in the same change as a
result. Until then a correctness case that fails is a failure, not a "within tolerance".

## Limits

* The abstention check is lexical (a fixed lexicon of declining phrases) and the number check sees digits only; neither reads the answer. An answer that mentions the
  wrong slab while saying so can fail `ABS.declines` although a reader might accept it; the gate reports it as a failure and the record carries the answer's digest.
* The endpoint-side counter is a lower bound on a shared endpoint; it cannot prove that no other request was made, and a control that relies on it is sharpest on a quiet endpoint.
* Identity is what the endpoint reports (alias, root, fingerprint). Nothing attests the weights.
* The build backend used to install the candidate is not hash-pinned; the installed tree is compared with the source at the locked commit instead.
* One run on one endpoint measures no variance.

## Not done

The retrieval library arm (`redevops-rag`), runtime-contracts as a candidate, the agent-harness as a candidate, a gate for a desktop or container release, an installed-artifact
(wheel or image) arm, Windows and macOS, a Go-port arm, tool-authorization scenarios, and a second model family.
