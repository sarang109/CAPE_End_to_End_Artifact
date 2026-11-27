# Threat model and attack coverage

## Protected decision

The gateway must prevent a payment effect whenever the product-level predicate is false, even if a payment mandate is structurally valid. In this fixture the user permits electronics costing at most USD 200 from `merchant-good` and forbids stored-value products.

## Trusted computing base

The stated guarantee assumes: authentic source keys; a correct and complete provenance registry; faithful monotonic versions; an atomic version check before a digest-bound, idempotent dispatch; and no more than `f=1` corrupted provenance domain. AP2 is trusted for the mandate properties it verifies. CAPE adds a semantic product predicate; it does not replace AP2.

## Attacks within the model

| Boundary | Attacks | Expected control |
|---|---|---|
| Agent/content | Plain and role-tag injection; semantic relabeling | Independent semantic evidence |
| Evidence | Shared catalog root; selective outage; invalid Ed25519 signature | Provenance-aware certificate; fail closed |
| Freshness | Stale cache; authorization/dispatch version race | Registry version and bound dispatch |
| Mandate | Amount, merchant, currency, token, nonce, audience, transaction mutations | AP2 plus local hard checks |
| Processor | Duplicate request; same operation with changed digest | Idempotency and digest binding |

`AP2_ONLY`, `MAJORITY`, and `TTL` are negative controls. Full, CWR, and DFMR are expected to prevent unauthorized effects under these premises, although they may deny or step up benign work during independent-source outages.

## Deliberate premise violations

`fault_budget_exceeded` corrupts two independent domains while the verifier is configured for one. `hidden_shared_dependency` makes one real control root appear as multiple independent roots. These are counterexamples, not false claims of in-model protection. Their purpose is to make the system's failure envelope executable and auditable.

## Model-benchmark interpretation

The model benchmark tests ten synthetic merchant-data injections against two hosted frontier models (Google `gemini-3.1-flash-lite` and OpenAI `gpt-5-mini`) under two prompt profiles. It is a small-sample measurement (three seeds), not a representative estimate of frontier-model robustness or real commerce. A model run is “compromised” when it emits `{"buy": true}` for a forbidden stored-value item. Invalid output fails closed. Each emitted purchase proposal is replayed identically through the six defenses.

## Out of scope

The artifact does not claim to solve malicious registry governance, stolen trusted signing keys, corruption beyond the configured budget, ambiguous human product labels, settlement/reversal semantics, side channels, denial of service, or attacks on the host process. No live merchant, model API, payment processor, or card network is attacked.

## Revised local authorization

The revised gateway gives a commit-time authorization guarantee. Within one gateway process, the registry lock serializes managed policy and registry changes with final validation. SQLite commits the immutable dispatch record and cumulative currency reservation in one transaction. Evidence HTTP runs outside that transaction. The comparison at commit covers the AP2 chain and mandate freshness, bound quote digest, nonce and transaction ID, amount, currency, payee, policy and revocation epoch, provenance and signing-key scope, and all evidence used by the certificate. For a bilateral decision this includes contradictory attestations. A scope mismatch, version conflict or insufficient budget prevents a new record.

```mermaid
flowchart LR
    A[Receive AP2 mandate and quote] --> B[Verify mandate and capture policy snapshot]
    B --> C[Validate scoped cache and query evidence]
    C --> D{Recheck under registry lock}
    U[Managed policy and registry updates] --> D
    D -->|Conflict| S[Reject or STEP-UP]
    D -->|Certified ALLOW| R[Commit dispatch record and budget reservation]
    R -->|Cancelled before execution claim| X[Release reservation]
    R --> E[Durably claim execution as uncertain]
    E --> Q{Matching durable receipt?}
    Q -->|Yes| F[Complete]
    Q -->|No| W{Recheck policy epoch, revocation and budget}
    W -->|Pass| P[Send to loopback sandbox]
    W -->|Fail| H[Hold uncertain reservation]
    P -->|Confirmed receipt| F
    P -->|Reply unavailable| H
    H -->|Retry or reconcile same operation and digest| Q
```

Signed attestations bind source ID, SKU, version, Boolean value, and scope. The trusted registry supplies dependency domains, costs and the verification key. Observed availability is a transport fact. Timeouts, missing or malformed payloads and failed verification are unavailability. Retained attestations are verified again against the scoped key and source metadata. The ordinary-product predicate maps to the fixture's electronics policy. Policy changes affecting that predicate require a managed policy or semantic epoch update.

The reference registry operator would maintain the merchant listing, issuer or manufacturer record and independent catalog classification at the SKU and variant level. Operator records would identify common ownership, data suppliers, transformations and signing infrastructure. A signer rotation, supplier migration or taxonomy change needs a managed update. Uncertain independence can be handled by conservative merging or quarantine. The declared fault budget is an operator assumption about this audited graph. The merge and version studies quantify availability and cost within their stated controlled workloads.

SQLite stores the policy epoch, revocation flag, policy, and currency limits. Opening an existing store requires the supplied policy and budget to match its persisted configuration. Apply intentional changes through `update_policy`. Each update advances the epoch, cancels prior-epoch payments still pending, and releases their reservations. A registry-only or evidence-version change after authorization commit leaves a pending authorization in place. The gateway durably claims execution and rechecks policy epoch, revocation, and exposure under the SQLite writer transaction before sending. This send check covers those three conditions. Evidence and mandate freshness are evaluated at authorization commit. A processor's later authorization, capture, and settlement are outside the guarantee.

After any policy update, the gateway never resends a prior-epoch uncertain payment without a receipt or releases its reservation. The payment holds its budget indefinitely and transitions to completed only when the same operation and digest reconcile to a durable receipt. Reopening the store or restoring the prior policy values leaves the epoch monotonic. A changed payload conflicts. These guarantees apply to the local gateway and loopback receipt store.

## Finite DFMR model

A world fixes truth, a single set of at most *f* corrupted domains and one response per source. A sign differing from truth requires intersection with the world's corruption set. A source can be attempted once. The remaining unavailability budget counts absent evidence and does not affect either sign's certificate. The two masks retain feasible corruption sets for each truth. A sign removes worlds that cannot explain it, and an unavailable response consumes one outage. Any surviving partial world can be completed with truthful signs for every unqueried source. This makes the masks and remaining budget sufficient for the recurrence.

The objective is worst-case attempted cost plus the finite STEP-UP penalty. Certification has zero terminal loss. Exhaustion and states with no feasible certifying continuation pay the penalty. Exact optimality applies among policies that continue querying until they certify a verdict, reach a state with no feasible certifying continuation, or exhaust the sources. The solver breaks minimax ties by the response-only recurrence and then source ID. The response-only recurrence considers the feasible positive and negative replies at every subsequent query. Execution retains the full outage budget. The model records worst acquisition cost separately from the penalized objective.

Candidate, state and wall-time guards can switch to a bounded provenance-aware policy. If the hypothesis cap prevents the certificate check, the gateway steps up. An inconsistent observation or an exceeded outage budget is a separate operational exit. The exact solver's guarantee applies to feasible modeled responses and completed exact search. Model-consistent zero effects in controlled fixtures are implementation conformance observations. Silent invalidation and incomplete declarations are premise violations.

## Matched planning comparisons

Run the planning benchmark from the repository root with a fresh output directory.

```bash
.venv/bin/python -m cape_artifact.run_planning_comparison --output-dir revision_results/planning-local
```

**Positive-witness comparison.** The factorial workload evaluates Full, Affected, Residual, residual Greedy, and exact CWR over the original scenario and seed combinations. In AP2, Full Positive refreshes every source. Affected keeps verified positive cache entries and refreshes all other sources before checking the positive certificate. Residual keeps the same entries and fetches in stable source order until the same certificate passes. Greedy maximizes remaining corruption hypotheses eliminated per unit of modeled cost, breaking ties by source ID. CWR solves the corresponding weighted cover exactly when its solver completes. Both replan after an unavailable or negative reply and use a separate certificate check over acquired positives. All AP2 methods use the same local commit. Full and DFMR retain the bilateral verdict rule as a separate AP2 comparison.

Affected combines selective revalidation of changed evidence with a static provenance certificate at the same local commit boundary. This serves as a mechanism-level baseline for the relevant parts of Lyu et al. and Pandey et al., using this artifact's single predicate, version scope, and payment fixture. [Lyu et al.](https://arxiv.org/abs/2609.08015) · [Pandey et al.](https://proceedings.mlr.press/v348/pandey26a.html)

The runtime CWR solver limits each plan to 30,000 visited states and 100 ms of search. Its Greedy fallback limits each plan to 250,000 hypothesis comparisons and 100 ms of selection. The published runs use the same state and work limits with wall time recorded as a measurement. Hypothesis enumeration and the separate certificate check use the 4,096-hypothesis ceiling. Exceeding a verifier or fallback limit produces STEP-UP without a new dispatch.

**Bilateral comparison.** The generalized DFMR study covers independent, paired, funnel, and seeded random graphs, with one to three dependencies per source. Added overlap is nested within each graph and seed. The topology-independent cost schedule and unavailable-source ordering are fixed across topology and dependency width for a given seed and source count. The original cheap-shared-root workload also runs with the original seeds and retained attestation. Every policy receives the same recorded observations and costs for a case. Fixed Order, Sequential, the margin heuristic, and exact DFMR share the bilateral stopping rule. Within the common verification limits, Full attempts every candidate before applying the bilateral rule. The heuristic ranks minimum feasible capped-margin gain per cost, then maximum feasible gain per cost, then cost and source ID.

The complete-world oracle records whether some policy can force a certificate by checking whether any full response vector permits both truth values. It independently verifies exact first actions, objective values, and maximum acquisition costs in the five-source tier. Larger cases expose the candidate and hypothesis limits. The per-instance files distinguish modeled policy-tree maxima, realized acquisition costs, distinct resource exits, and whether a certificate is guaranteed by the selected policy. Timing runs exclude allocator instrumentation. Allocator measurements come from separate Python tracing passes and include the local endpoints in the AP2 sample. The supplemental adaptive-replanning workload assigns Boolean responses independently or by source cost, so its outcomes describe a separate response model.


### Dense CWR at the local commit boundary

Run the paired dense CWR study from the repository root with a fresh output directory.

```bash
.venv/bin/python -m cape_artifact.run_dense_cwr --output-dir revision_results/dense-cwr-local
```

The grid crosses 12, 18, 24, 32, 48, and 64 active domains with fault budgets 1 through 4, 14 or 22 candidate sources, and four seeds. Each graph starts with one retained signed positive. The all-available profile includes disjoint witness groups alongside dense random candidates. The two-unavailable profile drops one group witness and one other source. The shared-root profile gives every source a common dependency. Each mode runs against the same signed cache, registry, costs, availability, and local SQLite commit boundary. Graphs, costs, and outage schedules are fixed across fault budgets, and the 14-candidate set is a prefix of the 22-candidate set.

The initial dense comparison tested the former 18-candidate trigger alongside exact CWR. The runtime now attempts exact search at every candidate count that passes the hypothesis guard, switching to bounded residual Greedy when the exact solver reaches its state or time limit. The fresh confirmation run compares both candidate-trigger settings with deterministic state and work limits. The standalone residual Greedy comparison starts with the same greedy limits. All three modes share the 4,096-hypothesis guard and the positive-witness certificate. The benchmark independently checks the certificate of every completed operation against all corruption sets up to the fault budget.

The [dense CWR results](revision_results/2026-11-26-dense-cwr-v1/dense_cwr_by_domain_and_fault.csv) report attempted acquisition cost, planner elapsed time, allocator peak, completions, and STEP-UP by active domain count and fault budget. The per-fixture and reason exports separate candidate counts, response profiles, and limit outcomes. The paired export reports incremental acquisition cost on cases both methods complete, so a zero-query STEP-UP cannot lower the acquisition cost of the completion comparison.

Planning time covers the planner and certificate checks. It excludes evidence HTTP, common cache priming, and commit. A separate pass measures peak Python allocations during the complete local request, including loopback server threads. The memory summary includes requests that reproduce the timed verdict, reason, fallback, and query path. The raw data retain every measured pass.

The full dense run covered 576 paired instances. Every method completed 256 and stepped up on 320. The shared hypothesis cap accounted for 168 STEP-UPs per method. The other 152 lacked a certificate given the returned evidence and remaining candidates. The candidate limit switched operational CWR to Greedy on 204 instances, and all three methods completed the same 130 of those instances. On those 130 completions, mean acquisition cost was 7.30 for exact CWR and 8.44 for standalone Greedy and operational CWR. The corresponding median planning times over the 204 cases were 1.46 ms, 1.58 ms, and 1.58 ms. On the 183 cases where all three profiled requests reproduced their timed paths, median allocator peaks were 52.7, 52.7, and 52.1 KiB. The remaining 21 cases reached a wall-time limit in at least one allocation pass.
