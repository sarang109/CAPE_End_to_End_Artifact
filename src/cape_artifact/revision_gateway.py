"""Scoped evidence acquisition and durable dispatch for the revised AP2 testbed."""
from __future__ import annotations

from dataclasses import asdict
from functools import partial
from time import perf_counter_ns

from .algorithms import CoverPlanningLimit, cwr_plan, residual_greedy_plan
from .ap2_flow import AP2Bundle, AP2Harness, PAYMENT_AUDIENCE
from .dfmr import Limits, PlanningLimit, WorldModel, acquire
from .evidence import EvidenceNetwork
from .local_commit import LocalCommit, operation_digest
from .models import ALLOW, DENY, STEP_UP, CacheEntry, Cart, Decision, Observation
from .sandbox import PaymentSandbox

EXACT_CWR_COMPARATOR = "CWR_EXACT"
REVISED_DEFENSES = ("FULL", "FULL_POSITIVE", "AFFECTED", "RESIDUAL", "GREEDY", "CWR", "DFMR")
CWR_CANDIDATE_LIMIT = 18
CWR_STATE_LIMIT = 30_000
CWR_TIME_LIMIT_MS = 100
GREEDY_WORK_LIMIT = 250_000
GREEDY_TIME_LIMIT_MS = 100


class RevisionGateway:
    def __init__(self, network: EvidenceNetwork, payment: PaymentSandbox,
                 ap2: AP2Harness, coordinator: LocalCommit, fault_budget: int = 1,
                 outages: int = 2, penalty: int | None = None, *,
                 state_limits_only: bool = False,
                 cwr_candidate_limit: int | None = None,
                 prefer_response: bool = True):
        if payment.receipt_db is None or coordinator.registry is not network.registry:
            raise ValueError("revised dispatch requires a shared registry and durable sandbox receipts")
        if payment.receipt_db.resolve() == coordinator.path.resolve():
            raise ValueError("authorization and receipt stores must use separate database files")
        self.network = network
        self.payment = payment
        self.ap2 = ap2
        self.coordinator = coordinator
        self.fault_budget = fault_budget
        self.outages = outages
        self.penalty = penalty
        self.state_limits_only = state_limits_only
        self.cwr_candidate_limit = cwr_candidate_limit
        self.prefer_response = prefer_response

    def authorize(self, defense: str, cart: Cart, bundle: AP2Bundle,
                  cache: dict[str, CacheEntry], race_hook=None) -> Decision:
        started = perf_counter_ns()
        result = self._authorize(defense, cart, bundle, cache, race_hook)
        result.latency_ms = (perf_counter_ns() - started) / 1_000_000
        return result

    def _authorize(self, defense, cart, bundle, cache, race_hook) -> Decision:
        if defense not in REVISED_DEFENSES and defense != EXACT_CWR_COMPARATOR:
            raise ValueError(f"unknown revised defense: {defense}")
        digest = operation_digest(cart, bundle.token)
        if (cart.operation_id, cart.operation_id) != (bundle.transaction_id, bundle.nonce):
            return Decision(DENY, "payment identity mismatch", terminal_reason="hard_policy")
        if bundle.audience != PAYMENT_AUDIENCE:
            return Decision(DENY, "payment audience mismatch", terminal_reason="hard_policy")
        prior = self.coordinator.prior(cart.operation_id, digest)
        if prior is not None:
            decision = self._execution_result(cart, digest, prior, Decision(STEP_UP, "", ap2_verified=True))
            if prior != "identity_conflict":
                decision.terminal_reason = "retry"
            if prior == "identity_conflict":
                decision.ap2_verified = False
            return decision

        snapshot = self.coordinator.snapshot()
        policy = snapshot.policy

        def hard_valid() -> bool:
            if (snapshot.revoked or not 0 < cart.amount_cents <= policy.max_amount_cents
                    or cart.currency not in policy.allowed_currencies
                    or cart.merchant_id not in policy.allowed_merchants
                    or "electronics" not in policy.allowed_categories
                    or "electronics" in policy.forbidden_categories):
                return False
            try:
                return not self.ap2.verify_cart(bundle, cart)
            except Exception:
                # SDK verification also raises types from its token dependencies.
                return False

        if not hard_valid():
            return Decision(DENY, "mandate or local policy rejected", terminal_reason="hard_policy")

        registry = self.network.registry
        with registry.lock:
            sources = {
                sid: Observation(sid, cart.sku, registry.version(sid), False,
                                 registry.dependencies(sid), registry.cost(sid))
                for sid in sorted(registry.sources)
            }
            retained = [
                cache[sid].observation for sid in sources
                if defense not in {"FULL", "FULL_POSITIVE"} and sid in cache
                and self.network.verifies(cache[sid].observation, sid, cart.sku, snapshot.scope)
                and (defense == "DFMR" or cache[sid].observation.allowed)
            ]
        retained_ids = {obs.source_id for obs in retained}
        candidates = [obs for sid, obs in sources.items() if sid not in retained_ids]
        decision = Decision(STEP_UP, "", ap2_verified=True)

        def fetch(sid: str):
            decision.queried_sources.append(sid)
            decision.query_cost += sources[sid].cost
            obs = self.network.fetch(sid, cart.sku, scope=snapshot.scope)
            decision.usable_attestations += obs is not None
            return obs

        if defense in {"DFMR", "FULL"}:
            result = acquire(retained, candidates, fetch, self.fault_budget,
                             outages=len(candidates) if defense == "FULL" else self.outages,
                             penalty=self.penalty, strategy="full" if defense == "FULL" else "exact",
                             limits=Limits(milliseconds=None) if self.state_limits_only else Limits(),
                             prefer_response=self.prefer_response)
            observations = result.observations
            decision.verdict = result.verdict
            decision.terminal_reason = result.reason
            decision.planning_ns = result.planning_ns
            decision.worst_objective = result.first_plan.worst_objective
            decision.worst_query_cost = result.first_plan.worst_query_cost
            decision.fallback = result.fallback
        elif defense in {"CWR", "GREEDY", EXACT_CWR_COMPARATOR}:
            observations = self._repair(defense, retained, candidates, fetch, decision)
        else:
            observations = self._scan_positive(defense, retained, candidates, fetch, decision)
        decision.reason = decision.terminal_reason
        decision.attestations = observations
        if race_hook:
            race_hook()

        def evidence_current() -> bool:
            return all(self.network.verifies(obs, obs.source_id, cart.sku, snapshot.scope)
                       for obs in observations)

        if decision.verdict != ALLOW:
            with registry.lock:
                if snapshot != self.coordinator.snapshot() or not hard_valid() or not evidence_current():
                    decision.verdict = STEP_UP
                    decision.reason = decision.terminal_reason = "snapshot_conflict"
            return decision

        record = {
            "defense": defense,
            "bound_predicate": "ordinary-product",
            "fault_budget": self.fault_budget,
            "policy_epoch": snapshot.policy_epoch,
            "registry_epoch": snapshot.registry_epoch,
            "scope": snapshot.scope,
            "evidence": [
                {**asdict(obs), "dependencies": sorted(obs.dependencies), "signature": obs.signature.hex()}
                for obs in observations
            ],
        }
        status = self.coordinator.commit(cart, digest, snapshot, record,
                                         lambda: hard_valid() and evidence_current())
        return self._execution_result(cart, digest, status, decision)

    def _scan_positive(self, defense, current, candidates, fetch, decision) -> list[Observation]:
        remaining = iter(candidates)
        while True:
            if defense == "RESIDUAL" and self._check_positive(current, decision):
                return current
            expected = next(remaining, None)
            if expected is None:
                self._check_positive(current, decision)
                return current
            obs = fetch(expected.source_id)
            if obs is not None and obs.allowed:
                if not self._same_snapshot(obs, expected):
                    decision.terminal_reason = "snapshot_conflict"
                    return current
                current.append(obs)

    def _check_positive(self, current, decision) -> bool:
        started = perf_counter_ns()
        try:
            if not WorldModel(current, [], self.fault_budget).initial[1]:
                decision.verdict = ALLOW
                decision.terminal_reason = "certified_allow"
                return True
            decision.terminal_reason = "exhausted"
            return False
        except PlanningLimit as exc:
            decision.terminal_reason = str(exc)
            return True
        finally:
            decision.planning_ns += perf_counter_ns() - started

    @staticmethod
    def _same_snapshot(obs, expected) -> bool:
        return (obs.version, obs.dependencies, obs.cost) == (
            expected.version, expected.dependencies, expected.cost
        )

    def _repair(self, defense, current, candidates, fetch, decision) -> list[Observation]:
        greedy = partial(residual_greedy_plan, work_limit=GREEDY_WORK_LIMIT,
                         time_limit_ms=None if self.state_limits_only else GREEDY_TIME_LIMIT_MS)
        exact = partial(cwr_plan, state_limit=CWR_STATE_LIMIT,
                        time_limit_ms=None if self.state_limits_only else CWR_TIME_LIMIT_MS)
        planner = greedy if defense == "GREEDY" else exact
        allow_fallback = defense == "CWR"
        remaining = {obs.source_id: obs for obs in candidates}
        try:
            while not self._check_positive(current, decision):
                if not remaining:
                    return current
                started = perf_counter_ns()
                try:
                    pending = list(remaining.values())
                    # Bound hypothesis enumeration for both planners. The
                    # positive certificate has its own check on acquired evidence.
                    WorldModel(current, pending, self.fault_budget)
                    if (allow_fallback and planner is exact and self.cwr_candidate_limit is not None
                            and len(pending) > self.cwr_candidate_limit):
                        planner = greedy
                        decision.fallback = "candidate_cap"
                    try:
                        plan = planner(current, pending, self.fault_budget)
                    except CoverPlanningLimit as exc:
                        if not allow_fallback or planner is greedy:
                            raise
                        decision.fallback = str(exc)
                        planner = greedy
                        plan = planner(current, pending, self.fault_budget)
                finally:
                    decision.planning_ns += perf_counter_ns() - started
                if not plan or not plan[1]:
                    decision.terminal_reason = "no_feasible_certificate"
                    return current
                for sid in plan[1]:
                    expected = remaining.pop(sid)
                    obs = fetch(sid)
                    if obs is None or not obs.allowed:
                        break
                    if not self._same_snapshot(obs, expected):
                        decision.terminal_reason = "snapshot_conflict"
                        return current
                    current.append(obs)
        except (CoverPlanningLimit, PlanningLimit) as exc:
            decision.terminal_reason = str(exc)
        return current

    def _execution_result(self, cart, digest, status, decision) -> Decision:
        if status in {"committed", "pending", "uncertain"}:
            status = self.coordinator.dispatch(
                cart.operation_id, digest,
                lambda: self.payment.dispatch_bound(cart.operation_id, digest),
                lambda: self.payment.has_receipt(cart.operation_id, digest),
            )
        decision.commit_status = status
        decision.payment_effect = status == "completed"
        decision.verdict = ALLOW if decision.payment_effect else STEP_UP
        if not decision.payment_effect or not decision.reason:
            decision.reason = status
        if status in {"identity_conflict", "snapshot_conflict", "budget_limit", "released"}:
            decision.terminal_reason = status
        return decision
