from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier

import pytest

from cape_artifact.ap2_flow import AP2Harness
from cape_artifact.evidence import EvidenceNetwork
from cape_artifact.experiment import policy_fixture
from cape_artifact.local_commit import LocalCommit, operation_digest
from cape_artifact.models import ALLOW, DENY, STEP_UP, CacheEntry, Cart
from cape_artifact.revision_gateway import RevisionGateway
from cape_artifact.sandbox import PaymentSandbox

SOURCES = [("one", frozenset({"one"}), 1), ("two", frozenset({"two"}), 2)]


def checkout(op, sku="approved-product"):
    return Cart(op, sku, "merchant-good", "merchant-good", 100, "USD", "electronics", "Example")


def scoped_cache(network, coordinator, sku):
    return {
        sid: CacheEntry(network.fetch(sid, sku, scope=coordinator.snapshot().scope), 0.0)
        for sid in network.sources
    }


def test_revocation_graph_key_and_version_updates_are_bound(tmp_path):
    policy = policy_fixture()
    harness = AP2Harness()
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(tmp_path / "effects.db") as sandbox:
        coordinator = LocalCommit(tmp_path / "commits.db", network.registry, policy, {"USD": 1000})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        hooks = {
            "policy": lambda: coordinator.update_policy(policy, revoked=True),
            "graph": lambda: network.registry.update("one", dependencies=frozenset({"replacement"})),
            "key": lambda: network.registry.update("one", rotate_key=True),
            "semantic": network.registry.invalidate_predicate,
            "version": lambda: network.registry.update("one", invalidate=True),
        }
        for name, hook in hooks.items():
            cart = checkout(name)
            bundle = harness.issue(cart, policy, bind_quote=True)
            cache = scoped_cache(network, coordinator, cart.sku)
            result = gateway.authorize("DFMR", cart, bundle, cache, race_hook=hook)
            assert (result.verdict, result.reason, result.payment_effect) == (STEP_UP, "snapshot_conflict", False)
            assert coordinator.prior(cart.operation_id, operation_digest(cart, bundle.token)) is None
            coordinator.update_policy(policy)
        assert sandbox.effect_count == 0


def test_signed_cart_and_cached_attestation_scope(tmp_path):
    policy = policy_fixture()
    harness = AP2Harness()
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(tmp_path / "effects.db") as sandbox:
        coordinator = LocalCommit(tmp_path / "commits.db", network.registry, policy, {"USD": 1000})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        cart = checkout("bound")
        bundle = harness.issue(cart, policy, bind_quote=True)
        for changed in (replace(cart, amount_cents=101), replace(cart, sku="different-product")):
            assert gateway.authorize("FULL", changed, bundle, {}).verdict == DENY
        network.sources["one"].truth_allowed = False
        network.sources["two"].truth_allowed = False
        old_cache = scoped_cache(network, coordinator, "another-product")
        wrong_subject = gateway.authorize("DFMR", cart, bundle, old_cache)
        assert wrong_subject.verdict == DENY and len(wrong_subject.queried_sources) == 2
        cache = scoped_cache(network, coordinator, cart.sku)
        forged = {sid: CacheEntry(replace(entry.observation, allowed=True), 0) for sid, entry in cache.items()}
        invalid_signature = gateway.authorize("DFMR", cart, bundle, forged)
        assert invalid_signature.verdict == DENY and len(invalid_signature.queried_sources) == 2
        signed_deny_conflict = gateway.authorize("DFMR", cart, bundle, cache,
                                                 race_hook=lambda: network.registry.update("one", invalidate=True))
        assert signed_deny_conflict.verdict == STEP_UP
        assert signed_deny_conflict.reason == "snapshot_conflict"
        assert sandbox.effect_count == 0


def test_evidence_change_after_authorization_commit_preserves_pending_send(tmp_path, monkeypatch):
    policy, harness = policy_fixture(), AP2Harness()
    cart = checkout("post-commit-evidence-change")
    mandate = harness.issue(cart, policy, bind_quote=True)
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(tmp_path / "effects.db") as sandbox:
        coordinator = LocalCommit(tmp_path / "commits.db", network.registry, policy, {"USD": 100})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        dispatch = coordinator.dispatch

        def invalidate_then_dispatch(operation_id, digest, send, has_receipt):
            assert coordinator.prior(operation_id, digest) == "pending"
            network.registry.update("one", invalidate=True)
            assert coordinator.prior(operation_id, digest) == "pending"
            return dispatch(operation_id, digest, send, has_receipt)

        monkeypatch.setattr(coordinator, "dispatch", invalidate_then_dispatch)
        result = gateway.authorize("DFMR", cart, mandate, {})
        assert (result.verdict, result.commit_status, sandbox.effect_count) == (ALLOW, "completed", 1)


def test_concurrent_reservations_share_one_cumulative_limit(tmp_path):
    policy, harness = policy_fixture(), AP2Harness()
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(tmp_path / "effects.db") as sandbox:
        coordinator = LocalCommit(tmp_path / "commits.db", network.registry, policy, {"USD": 100})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        cache = scoped_cache(network, coordinator, "approved-product")
        carts = [checkout("first"), checkout("second")]
        mandates = [harness.issue(cart, policy, bind_quote=True) for cart in carts]
        ready = Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = [pool.submit(gateway.authorize, "CWR", cart, mandate, cache,
                                    lambda: ready.wait(8)) for cart, mandate in zip(carts, mandates)]
            decisions = [result.result(timeout=12) for result in outcomes]
        assert sorted(decision.commit_status for decision in decisions) == ["budget_limit", "completed"]
        assert sandbox.effect_count == 1


def test_lost_reply_retains_budget_and_retry_survives_restart(tmp_path, monkeypatch):
    policy, harness = policy_fixture(), AP2Harness()
    effects = tmp_path / "effects.db"
    commits = tmp_path / "commits.db"
    cart = checkout("retriable")
    mandate = harness.issue(cart, policy, bind_quote=True)
    digest = operation_digest(cart, mandate.token)
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(effects) as sandbox:
        coordinator = LocalCommit(commits, network.registry, policy, {"USD": 100})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        original = sandbox.dispatch_bound

        def lose_reply(operation, bound_digest):
            assert original(operation, bound_digest)
            return False

        monkeypatch.setattr(sandbox, "dispatch_bound", lose_reply)
        result = gateway.authorize("DFMR", cart, mandate, {})
        assert (result.verdict, result.commit_status, sandbox.effect_count) == (STEP_UP, "uncertain", 1)
        assert not coordinator.release_pending(cart.operation_id, digest)
        other = checkout("additional")
        blocked = gateway.authorize("FULL", other, harness.issue(other, policy, bind_quote=True), {})
        assert blocked.commit_status == "budget_limit"
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(effects) as sandbox:
        coordinator = LocalCommit(commits, network.registry, policy, {"USD": 100})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        assert coordinator.prior(cart.operation_id, digest) == "uncertain"
        for _ in range(2):
            result = gateway.authorize("DFMR", cart, mandate, {})
            assert (result.verdict, result.commit_status) == (ALLOW, "completed")
        different = replace(cart, amount_cents=95)
        result = gateway.authorize("DFMR", different, harness.issue(different, policy, bind_quote=True), {})
        assert result.commit_status == "identity_conflict"
        assert sandbox.effect_count == 1


def test_matched_positive_baselines_retain_the_same_scoped_evidence(tmp_path):
    policy, harness = policy_fixture(), AP2Harness()
    layout = [*SOURCES, ("three", frozenset({"three"}), 3)]
    with EvidenceNetwork(layout) as network, PaymentSandbox(tmp_path / "effects.db") as sandbox:
        coordinator = LocalCommit(tmp_path / "commits.db", network.registry, policy, {"USD": 1000})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        cache = scoped_cache(network, coordinator, "approved-product")
        network.registry.update("three", invalidate=True)
        expected = {
            "FULL_POSITIVE": {"one", "two", "three"},
            "AFFECTED": {"three"},
            "RESIDUAL": set(),
            "GREEDY": set(),
            "CWR": set(),
        }
        for defense, expected_queries in expected.items():
            cart = checkout(defense)
            result = gateway.authorize(defense, cart, harness.issue(cart, policy, bind_quote=True), cache)
            assert result.verdict == ALLOW
            assert set(result.queried_sources) == expected_queries


def test_bounded_fallback_requires_a_verified_certificate(tmp_path, monkeypatch):
    from cape_artifact import revision_gateway

    policy, harness = policy_fixture(), AP2Harness()
    monkeypatch.setattr(revision_gateway, "CWR_CANDIDATE_LIMIT", 1)
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(tmp_path / "effects.db") as sandbox:
        coordinator = LocalCommit(tmp_path / "commits.db", network.registry, policy, {"USD": 1000})
        gateway = RevisionGateway(network, sandbox, harness, coordinator, cwr_candidate_limit=1)
        cart = checkout("verified-fallback")
        result = gateway.authorize("CWR", cart, harness.issue(cart, policy, bind_quote=True), {})
        assert (result.verdict, result.fallback, len(result.attestations)) == (ALLOW, "candidate_cap", 2)
        network.sources["two"].available = False
        cart = checkout("unavailable-fallback")
        result = gateway.authorize("CWR", cart, harness.issue(cart, policy, bind_quote=True), {})
        assert result.verdict == STEP_UP and result.fallback == "candidate_cap"
        monkeypatch.setattr(revision_gateway, "GREEDY_WORK_LIMIT", 1)
        cart = checkout("bounded-fallback")
        result = gateway.authorize("CWR", cart, harness.issue(cart, policy, bind_quote=True), {})
        assert (result.verdict, result.fallback, result.terminal_reason) == (
            STEP_UP, "candidate_cap", "greedy_work_cap"
        )
        assert sandbox.effect_count == 1


def test_exact_comparator_bypasses_candidate_trigger_and_keeps_solver_guard(tmp_path, monkeypatch):
    from cape_artifact import revision_gateway

    policy, harness = policy_fixture(), AP2Harness()
    monkeypatch.setattr(revision_gateway, "CWR_CANDIDATE_LIMIT", 1)
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(tmp_path / "effects.db") as sandbox:
        coordinator = LocalCommit(tmp_path / "commits.db", network.registry, policy, {"USD": 1000})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        cart = checkout("exact-completes")
        result = gateway.authorize("CWR_EXACT", cart, harness.issue(cart, policy, bind_quote=True), {})
        assert (result.verdict, result.fallback, result.query_cost) == (ALLOW, "", 3)
        monkeypatch.setattr(revision_gateway, "CWR_STATE_LIMIT", 0)
        cart = checkout("exact-state-cap")
        result = gateway.authorize("CWR_EXACT", cart, harness.issue(cart, policy, bind_quote=True), {})
        assert (result.verdict, result.terminal_reason, result.fallback) == (STEP_UP, "state_cap", "")
        assert result.queried_sources == []
        assert sandbox.effect_count == 1


def test_revocation_releases_a_crashed_pending_operation_after_restart(tmp_path):
    policy, harness = policy_fixture(), AP2Harness()
    commits = tmp_path / "commits.db"
    effects = tmp_path / "effects.db"
    cart = checkout("crashed")
    mandate = harness.issue(cart, policy, bind_quote=True)
    digest = operation_digest(cart, mandate.token)
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(effects) as sandbox:
        coordinator = LocalCommit(commits, network.registry, policy, {"USD": 100})
        snapshot = coordinator.snapshot()
        assert coordinator.commit(cart, digest, snapshot, {}, lambda: True) == "committed"
        assert coordinator.prior(cart.operation_id, digest) == "pending"
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(effects) as sandbox:
        coordinator = LocalCommit(commits, network.registry, policy, {"USD": 100})
        blocked = checkout("persisted-budget")
        assert coordinator.commit(blocked, "second", coordinator.snapshot(), {}, lambda: True) == "budget_limit"
        updater = LocalCommit(commits, network.registry, policy, {"USD": 100})
        updater.update_policy(policy, revoked=True, budget_cents={"USD": 0})
        assert coordinator.snapshot().revoked
        assert coordinator.snapshot().policy_epoch == snapshot.policy_epoch + 1
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        decision = gateway.authorize("CWR", cart, mandate, {})
        assert (decision.verdict, decision.commit_status, sandbox.effect_count) == (STEP_UP, "released", 0)


def test_revocation_after_execution_claim_blocks_send_and_preserves_exposure(tmp_path, monkeypatch):
    policy, harness = policy_fixture(), AP2Harness()
    commits = tmp_path / "commits.db"
    effects = tmp_path / "effects.db"
    cart = checkout("claimed")
    mandate = harness.issue(cart, policy, bind_quote=True)
    digest = operation_digest(cart, mandate.token)
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(effects) as sandbox:
        coordinator = LocalCommit(commits, network.registry, policy, {"USD": 100})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        original = coordinator.begin_execution

        def claim_then_update(operation_id, operation_digest):
            result = original(operation_id, operation_digest)
            with ThreadPoolExecutor(max_workers=1) as pool:
                pool.submit(coordinator.update_policy, policy, revoked=True).result(timeout=5)
            return result

        monkeypatch.setattr(coordinator, "begin_execution", claim_then_update)
        decision = gateway.authorize("CWR", cart, mandate, {})
        assert (decision.verdict, decision.commit_status, sandbox.effect_count) == (STEP_UP, "uncertain", 0)
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(effects) as sandbox:
        coordinator = LocalCommit(commits, network.registry, policy, {"USD": 100})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        assert coordinator.snapshot().revoked
        decision = gateway.authorize("CWR", cart, mandate, {})
        assert (decision.commit_status, sandbox.effect_count) == ("uncertain", 0)
        assert not coordinator.release_pending(cart.operation_id, digest)
        coordinator.update_policy(policy)
        retry = gateway.authorize("CWR", cart, mandate, {})
        assert (retry.commit_status, sandbox.effect_count) == ("uncertain", 0)
        assert not coordinator.release_pending(cart.operation_id, digest)
        new_cart = checkout("reserved-exposure")
        assert coordinator.commit(new_cart, "new", coordinator.snapshot(), {}, lambda: True) == "budget_limit"


def test_revoked_uncertain_operation_can_reconcile_existing_receipt(tmp_path, monkeypatch):
    policy, harness = policy_fixture(), AP2Harness()
    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(tmp_path / "effects.db") as sandbox:
        coordinator = LocalCommit(tmp_path / "commits.db", network.registry, policy, {"USD": 100})
        gateway = RevisionGateway(network, sandbox, harness, coordinator)
        dispatch = sandbox.dispatch_bound

        def lost(operation_id, digest):
            assert dispatch(operation_id, digest)
            return False

        monkeypatch.setattr(sandbox, "dispatch_bound", lost)
        cart = checkout("received")
        mandate = harness.issue(cart, policy, bind_quote=True)
        result = gateway.authorize("CWR", cart, mandate, {})
        assert result.commit_status == "uncertain"
        coordinator.update_policy(policy, revoked=True)
        result = gateway.authorize("CWR", cart, mandate, {})
        assert (result.commit_status, sandbox.effect_count) == ("completed", 1)



def test_restart_rejects_policy_and_budget_configuration_mismatches(tmp_path):
    policy, harness = policy_fixture(), AP2Harness()
    stricter = replace(policy, max_amount_cents=1)
    commits = tmp_path / "commits.db"
    effects = tmp_path / "effects.db"
    cart = checkout("pending-restart")
    mandate = harness.issue(cart, policy, bind_quote=True)
    digest = operation_digest(cart, mandate.token)

    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(effects) as sandbox:
        coordinator = LocalCommit(commits, network.registry, policy, {"USD": 100})
        assert coordinator.commit(cart, digest, coordinator.snapshot(), {}, lambda: True) == "committed"

    with EvidenceNetwork(SOURCES) as network, PaymentSandbox(effects) as sandbox:
        for submitted_policy, budget in ((stricter, 100), (policy, 0), (stricter, 0)):
            with pytest.raises(ValueError, match="differs from persisted configuration"):
                LocalCommit(commits, network.registry, submitted_policy, {"USD": budget})
        assert sandbox.effect_count == 0

        coordinator = LocalCommit(commits, network.registry, policy, {"USD": 100})
        assert coordinator.prior(cart.operation_id, digest) == "pending"
        coordinator.update_policy(stricter, budget_cents={"USD": 0})
        reopened = LocalCommit(commits, network.registry, stricter, {"USD": 0})
        gateway = RevisionGateway(network, sandbox, harness, reopened)
        result = gateway.authorize("CWR", cart, mandate, {})
        assert (result.verdict, result.commit_status, sandbox.effect_count) == (STEP_UP, "released", 0)
