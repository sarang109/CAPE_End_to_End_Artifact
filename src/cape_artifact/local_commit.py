"""Durable policy, authorization, and cumulative reservation for the local gateway."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable

from .evidence import Registry, canonical_json
from .models import Cart, Policy


@dataclass(frozen=True)
class PolicySnapshot:
    policy: Policy
    policy_epoch: int
    registry_epoch: int
    revoked: bool
    scope: str


def operation_digest(cart: Cart, token: str) -> str:
    return hashlib.sha256(canonical_json({"cart": asdict(cart), "mandate": token})).hexdigest()


class LocalCommit:
    """Serialize managed registry changes and persist policy and dispatch permissions.

    The first transaction reserves budget and records authorization. A durable
    execution claim precedes dispatch. A second transaction orders policy
    changes against the final check and the loopback send.
    """

    def __init__(self, path: Path, registry: Registry, policy: Policy,
                 budget_cents: dict[str, int]):
        self.path = path
        self.registry = registry
        budget = self._budget_payload(budget_cents)
        with self._write() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS authorizations (
                    operation_id TEXT PRIMARY KEY, digest TEXT NOT NULL,
                    currency TEXT NOT NULL, amount_cents INTEGER NOT NULL,
                    dispatch_record BLOB NOT NULL,
                    state TEXT NOT NULL CHECK (state IN ('pending', 'uncertain', 'completed', 'released')),
                    committed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    policy_epoch INTEGER NOT NULL
                )
            """)
            if "policy_epoch" not in {column[1] for column in db.execute("PRAGMA table_info(authorizations)")}:
                db.execute("ALTER TABLE authorizations ADD COLUMN policy_epoch INTEGER NOT NULL DEFAULT -1")
                db.execute("UPDATE authorizations SET state = 'released' WHERE state = 'pending'")
            db.execute("""
                CREATE TABLE IF NOT EXISTS policy_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1), epoch INTEGER NOT NULL,
                    revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
                    policy BLOB NOT NULL, budget BLOB NOT NULL
                )
            """)
            db.execute("INSERT OR IGNORE INTO policy_state VALUES (1, 0, 0, ?, ?)",
                       (self._policy_payload(policy), budget))
            stored, stored_budget = self._snapshot(db)
            if stored.policy != policy or stored_budget != budget_cents:
                raise ValueError("constructor policy or budget differs from persisted configuration")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    @contextmanager
    def _write(self):
        with self.registry.lock, closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _budget_payload(budget_cents: dict[str, int]) -> bytes:
        if any(type(limit) is not int or limit < 0 for limit in budget_cents.values()):
            raise ValueError("budget limits must be nonnegative whole minor units")
        return canonical_json(budget_cents)

    @staticmethod
    def _policy_payload(policy: Policy) -> bytes:
        return canonical_json({
            name: sorted(value) if isinstance(value, frozenset) else value
            for name, value in asdict(policy).items()
        })

    def _snapshot(self, db: sqlite3.Connection) -> tuple[PolicySnapshot, dict[str, int]]:
        epoch, revoked, policy, budget = db.execute(
            "SELECT epoch, revoked, policy, budget FROM policy_state WHERE id = 1"
        ).fetchone()
        policy = Policy(**{
            name: frozenset(value) if isinstance(value, list) else value
            for name, value in json.loads(policy).items()
        })
        scope = f"{self.registry.instance}:ordinary-product:{epoch}:{self.registry.epoch}"
        return PolicySnapshot(policy, epoch, self.registry.epoch, bool(revoked), scope), json.loads(budget)

    def update_policy(self, policy: Policy, *, revoked: bool = False,
                      budget_cents: dict[str, int] | None = None) -> None:
        budget = None if budget_cents is None else self._budget_payload(budget_cents)
        with self._write() as db:
            db.execute("""
                UPDATE policy_state SET policy = ?, revoked = ?, epoch = epoch + 1,
                budget = COALESCE(?, budget) WHERE id = 1
            """, (self._policy_payload(policy), int(revoked), budget))
            # Pending reservations have not reached an executor. Release them
            # when their authorization epoch changes. Uncertain exposure stays.
            db.execute("UPDATE authorizations SET state = 'released' WHERE state = 'pending'")

    def snapshot(self) -> PolicySnapshot:
        with self.registry.lock, closing(self._connect()) as db:
            return self._snapshot(db)[0]

    @staticmethod
    def _prior(db, operation_id: str):
        return db.execute("""
            SELECT digest, state, policy_epoch, currency FROM authorizations WHERE operation_id = ?
        """, (operation_id,)).fetchone()

    def prior(self, operation_id: str, digest: str) -> str | None:
        with closing(self._connect()) as db:
            row = self._prior(db, operation_id)
        return None if row is None else row[1] if row[0] == digest else "identity_conflict"

    @staticmethod
    def _spent(db, currency: str) -> int:
        spent, = db.execute("""
            SELECT COALESCE(SUM(amount_cents), 0) FROM authorizations
            WHERE currency = ? AND state != 'released'
        """, (currency,)).fetchone()
        return spent

    def commit(self, cart: Cart, digest: str, snapshot: PolicySnapshot,
               record: dict, verify: Callable[[], bool]) -> str:
        with self._write() as db:
            prior = self._prior(db, cart.operation_id)
            if prior is not None:
                return prior[1] if prior[0] == digest else "identity_conflict"
            current, budget = self._snapshot(db)
            if snapshot != current or current.revoked or not verify():
                return "snapshot_conflict"
            if not 0 < cart.amount_cents <= budget.get(cart.currency, 0) - self._spent(db, cart.currency):
                return "budget_limit"
            db.execute("""
                INSERT INTO authorizations
                (operation_id, digest, currency, amount_cents, dispatch_record, state, policy_epoch)
                VALUES (?, ?, ?, ?, ?, 'pending', ?)
            """, (cart.operation_id, digest, cart.currency, cart.amount_cents,
                  canonical_json({"cart": asdict(cart), "authorization": record}), snapshot.policy_epoch))
            return "committed"

    def release_pending(self, operation_id: str, digest: str) -> bool:
        with self._write() as db:
            result = db.execute("""
                UPDATE authorizations SET state = 'released'
                WHERE operation_id = ? AND digest = ? AND state = 'pending'
            """, (operation_id, digest))
            return result.rowcount == 1

    def _can_send(self, db, epoch: int, currency: str) -> bool:
        snapshot, budget = self._snapshot(db)
        return (not snapshot.revoked and snapshot.policy_epoch == epoch
                and self._spent(db, currency) <= budget.get(currency, 0))

    def begin_execution(self, operation_id: str, digest: str) -> str:
        with self._write() as db:
            row = self._prior(db, operation_id)
            if row is None or row[0] != digest:
                raise ValueError("execution must match a committed operation")
            _, state, epoch, currency = row
            if state == "pending":
                state = "uncertain" if self._can_send(db, epoch, currency) else "released"
                db.execute("UPDATE authorizations SET state = ? WHERE operation_id = ?", (state, operation_id))
            return state

    def dispatch(self, operation_id: str, digest: str, send: Callable[[], bool],
                 has_receipt: Callable[[], bool]) -> str:
        """Recheck in the writer transaction right before sending to the local sandbox."""
        status = self.begin_execution(operation_id, digest)
        if status != "uncertain":
            return status
        with self._write() as db:
            _, state, epoch, currency = self._prior(db, operation_id)
            if state != "uncertain":
                return state
            if has_receipt() or (self._can_send(db, epoch, currency) and send()):
                db.execute("UPDATE authorizations SET state = 'completed' WHERE operation_id = ?", (operation_id,))
                return "completed"
            return "uncertain"
