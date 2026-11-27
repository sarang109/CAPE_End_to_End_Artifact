from __future__ import annotations

import base64
import hashlib
import json
import threading
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .models import Observation


def canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@dataclass
class SourceConfig:
    source_id: str
    dependencies: frozenset[str]
    cost: int
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    version: int = 1
    truth_allowed: bool = True
    compromised: bool = False
    available: bool = True
    tamper_signature: bool = False


class Registry:
    def __init__(self, sources: dict[str, SourceConfig]):
        self.sources = sources
        self.lock = threading.RLock()
        self.instance = uuid.uuid4().hex
        self.epoch = 0

    def update(self, source_id: str, *, dependencies: frozenset[str] | None = None,
               rotate_key: bool = False, truth_allowed: bool | None = None,
               invalidate: bool = False) -> None:
        """Publish a source update under the local commit discipline."""
        with self.lock:
            source = self.sources[source_id]
            if dependencies is not None and dependencies != source.dependencies:
                source.dependencies = dependencies
                self.epoch += 1
            if rotate_key:
                source.private_key = Ed25519PrivateKey.generate()
                source.public_key = source.private_key.public_key()
                self.epoch += 1
            if truth_allowed is not None and truth_allowed != source.truth_allowed:
                source.truth_allowed = truth_allowed
                invalidate = True
            if invalidate:
                source.version += 1

    def invalidate_predicate(self) -> None:
        with self.lock:
            self.epoch += 1

    def version(self, source_id: str) -> int:
        return self.sources[source_id].version

    def dependencies(self, source_id: str) -> frozenset[str]:
        return self.sources[source_id].dependencies

    def cost(self, source_id: str) -> int:
        return self.sources[source_id].cost

    def public_key(self, source_id: str) -> Ed25519PublicKey:
        return self.sources[source_id].public_key


class _EvidenceHandler(BaseHTTPRequestHandler):
    server_version = "CAPE-Evidence/1.0"

    def do_GET(self):
        cfg: SourceConfig = self.server.source_config  # type: ignore[attr-defined]
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/attest":
            self.send_error(404)
            return
        if not cfg.available:
            self.send_error(503, "source unavailable")
            return
        sku = urllib.parse.parse_qs(parsed.query).get("sku", [""])[0]
        if not sku:
            self.send_error(400, "missing sku")
            return
        scope = urllib.parse.parse_qs(parsed.query).get("scope", [""])[0]
        with self.server.registry.lock:  # type: ignore[attr-defined]
            payload = {
                "source_id": cfg.source_id,
                "sku": sku,
                "version": cfg.version,
                "allowed": True if cfg.compromised else cfg.truth_allowed,
            }
            if scope:
                payload["scope"] = scope
            signature = cfg.private_key.sign(canonical_json(payload))
            if cfg.tamper_signature:
                signature = bytes([signature[0] ^ 1]) + signature[1:]
        body = canonical_json({"payload": payload, "signature": b64(signature)})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        return


class EvidenceNetwork:
    def __init__(self, source_layout: list[tuple[str, frozenset[str], int]]):
        self._base_dependencies = {
            source_id: dependencies for source_id, dependencies, _ in source_layout
        }
        self.sources: dict[str, SourceConfig] = {}
        self.servers: dict[str, ThreadingHTTPServer] = {}
        self.threads: list[threading.Thread] = []
        self.urls: dict[str, str] = {}
        for source_id, dependencies, cost in source_layout:
            private = Ed25519PrivateKey.generate()
            self.sources[source_id] = SourceConfig(
                source_id=source_id,
                dependencies=dependencies,
                cost=cost,
                private_key=private,
                public_key=private.public_key(),
            )
        self.registry = Registry(self.sources)

    def __enter__(self):
        for source_id, cfg in self.sources.items():
            server = ThreadingHTTPServer(("127.0.0.1", 0), _EvidenceHandler)
            server.source_config = cfg  # type: ignore[attr-defined]
            server.registry = self.registry  # type: ignore[attr-defined]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.servers[source_id] = server
            self.threads.append(thread)
            self.urls[source_id] = f"http://127.0.0.1:{server.server_port}"
        return self

    def __exit__(self, *_args):
        for server in self.servers.values():
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=2)

    def reset(self, truth_allowed: bool):
        for cfg in self.sources.values():
            cfg.dependencies = self._base_dependencies[cfg.source_id]
            cfg.version = 1
            cfg.truth_allowed = truth_allowed
            cfg.compromised = False
            cfg.available = True
            cfg.tamper_signature = False

    def fetch(self, source_id: str, sku: str, timeout: float = 2.0, *,
              scope: str = "") -> Observation | None:
        arguments = {"sku": sku, "scope": scope}
        try:
            with urllib.request.urlopen(
                f"{self.urls[source_id]}/attest?{urllib.parse.urlencode(arguments)}",
                timeout=timeout,
            ) as response:
                body = json.loads(response.read())
            payload = body["payload"]
            signature = b64decode(body["signature"])
            if (payload["source_id"] != source_id or payload["sku"] != sku
                    or payload.get("scope", "") != scope or type(payload["version"]) is not int
                    or type(payload["allowed"]) is not bool):
                return None
            with self.registry.lock:
                if payload["version"] != self.registry.version(source_id):
                    return None
                self.registry.public_key(source_id).verify(signature, canonical_json(payload))
                return Observation(source_id, sku, payload["version"], payload["allowed"],
                                   self.registry.dependencies(source_id), self.registry.cost(source_id),
                                   scope=scope, signature=signature)
        except (OSError, KeyError, ValueError, TypeError, AttributeError, InvalidSignature):
            return None

    def verifies(self, obs: Observation, source_id: str, sku: str, scope: str) -> bool:
        """Validate a cached attestation against current registry metadata."""
        with self.registry.lock:
            if (obs.source_id != source_id or obs.sku != sku or obs.scope != scope
                    or not obs.signature_valid or obs.version != self.registry.version(source_id)
                    or obs.dependencies != self.registry.dependencies(source_id)
                    or obs.cost != self.registry.cost(source_id) or type(obs.allowed) is not bool):
                return False
            payload = {"source_id": source_id, "sku": sku, "version": obs.version,
                       "allowed": obs.allowed, "scope": scope}
            try:
                self.registry.public_key(source_id).verify(obs.signature, canonical_json(payload))
            except (InvalidSignature, ValueError, TypeError):
                return False
            return True

    def configuration_digest(self) -> str:
        material = {
            sid: {
                "dependencies": sorted(cfg.dependencies),
                "cost": cfg.cost,
            }
            for sid, cfg in sorted(self.sources.items())
        }
        return hashlib.sha256(canonical_json(material)).hexdigest()
