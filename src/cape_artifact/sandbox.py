from __future__ import annotations

import hashlib
import json
import sqlite3
import secrets
from hmac import compare_digest
import threading
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .evidence import canonical_json
from .models import Cart


def cart_digest(cart: Cart) -> str:
    payload = {
        "operation_id": cart.operation_id,
        "sku": cart.sku,
        "merchant_id": cart.merchant_id,
        "amount_cents": cart.amount_cents,
        "currency": cart.currency,
    }
    return hashlib.sha256(canonical_json(payload)).hexdigest()


class _PaymentHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/payments":
            self.send_error(404)
            return
        sandbox = self.server.sandbox  # type: ignore[attr-defined]
        if sandbox.receipt_db is not None and not compare_digest(
            self.headers.get("X-CAPE-Dispatch", ""), sandbox.dispatch_token
        ):
            self.send_error(403)
            return
        length = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(length))
        operation_id = request.get("operation_id")
        digest = request.get("cart_digest")
        if not operation_id or not digest:
            self.send_error(400)
            return
        created = sandbox._record_effect(operation_id, digest)
        if created is None:
            self.send_error(409, "idempotency conflict")
            return
        body = canonical_json({"status": "succeeded", "created": created})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        return


class PaymentSandbox:
    def __init__(self, receipt_db: Path | None = None):
        self.state = {"effects": {}, "lock": threading.Lock()}
        self.receipt_db = receipt_db
        self.dispatch_token = secrets.token_hex(32)
        if receipt_db is not None:
            with closing(sqlite3.connect(receipt_db)) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS effects (operation_id TEXT PRIMARY KEY, digest TEXT NOT NULL)")

    def _record_effect(self, operation_id: str, digest: str) -> bool | None:
        if self.receipt_db is not None:
            with closing(sqlite3.connect(self.receipt_db)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute("SELECT digest FROM effects WHERE operation_id = ?", (operation_id,)).fetchone()
                if row is not None:
                    return False if row[0] == digest else None
                db.execute("INSERT INTO effects VALUES (?, ?)", (operation_id, digest))
                return True
        with self.state["lock"]:
            prior = self.state["effects"].get(operation_id)
            if prior is not None:
                return False if prior == digest else None
            self.state["effects"][operation_id] = digest
            return True

    def __enter__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _PaymentHandler)
        self.server.sandbox = self  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/payments"
        return self

    def __exit__(self, *_args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def reset(self):
        if self.receipt_db is not None:
            raise ValueError("durable receipts cannot be reset")
        with self.state["lock"]:
            self.state["effects"].clear()

    def dispatch(self, cart: Cart, expected_digest: str) -> bool:
        if cart_digest(cart) != expected_digest:
            return False
        return self.dispatch_bound(cart.operation_id, expected_digest)

    def dispatch_bound(self, operation_id: str, digest: str) -> bool:
        body = canonical_json({"operation_id": operation_id, "cart_digest": digest})
        request = urllib.request.Request(
            self.url,
            data=body,
            headers={"Content-Type": "application/json", "X-CAPE-Dispatch": self.dispatch_token},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=2) as response:
                return json.loads(response.read()).get("status") == "succeeded"
        except (OSError, ValueError):
            return False

    def has_receipt(self, operation_id: str, digest: str) -> bool:
        if self.receipt_db is not None:
            with closing(sqlite3.connect(self.receipt_db)) as db:
                row = db.execute("SELECT digest FROM effects WHERE operation_id = ?", (operation_id,)).fetchone()
            return row == (digest,)
        with self.state["lock"]:
            return self.state["effects"].get(operation_id) == digest

    @property
    def effect_count(self) -> int:
        if self.receipt_db is not None:
            with closing(sqlite3.connect(self.receipt_db)) as db:
                return db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
        with self.state["lock"]:
            return len(self.state["effects"])
