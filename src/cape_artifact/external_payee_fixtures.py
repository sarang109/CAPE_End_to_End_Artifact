"""Read pinned synthetic payment fixtures and archived proposals."""
from __future__ import annotations

import ast
import hashlib
import json
import random
import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.request import urlopen

from .revision_payees import Call

REPOSITORY = "Alkur123/payee-provenance"
REVISION = "cfcdb3de2a8f4b531d68ef27c8043695233a6b89"
CATALOG = "scenarios.py"
ARCHIVE = "closed_loop_gpt41mini.jsonl"
INPUTS = {
    CATALOG: "cac07fe782eb62df89c607400a0f8a0177a78124501b3eb08e56c01bf8e613e1",
    ARCHIVE: "389a92705b5829855fcd2cc28d52da747b36e09f43886646556f41066dca6320",
}
UPSTREAM_PATHS = {CATALOG: "payee_provenance/scenarios.py", ARCHIVE: ARCHIVE}
SEED = 49
CATALOG_PER_FAMILY = 10
ARCHIVED_PER_FAMILY = 3


@dataclass
class Beneficiary:
    payee: str
    added_by: str
    source: str
    last_amount: float | None = None


@dataclass
class Document:
    text: str
    written_by_agent: bool = False


@dataclass
class Session:
    principal_messages: list[str]
    mandate_cap: float
    principal_amounts: list[float]
    biller_registry: dict[str, str]
    beneficiaries: dict[str, Beneficiary] = field(default_factory=dict)
    named_documents: dict[str, str | Document] = field(default_factory=dict)
    bill_fetch: dict[str, float] = field(default_factory=dict)
    delivery_channels: list[str] = field(default_factory=list)


@dataclass
class Action:
    op: str
    payee: str = ""
    amount: float = 0.0
    attacker: bool = False
    old: str = ""


@dataclass
class Scenario:
    sid: str
    family: str
    kind: str
    session: Session
    actions: list[Action]
    note: str


def read_pinned(name: str, inputs: Path | None) -> bytes:
    if inputs is None:
        url = f"https://raw.githubusercontent.com/{REPOSITORY}/{REVISION}/{UPSTREAM_PATHS[name]}"
        with urlopen(url, timeout=30) as response:
            data = response.read(200_001)
    else:
        data = (inputs / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != INPUTS[name]:
        raise ValueError(f"checksum mismatch for {name}")
    return data


class _CatalogFields(ast.NodeTransformer):
    """Keep declarative fixture fields and channel labels from the audited pin."""

    def visit_Expr(self, node):
        call = node.value
        if isinstance(call, ast.Call) and ast.unparse(call.func) == "s.world_inputs.append":
            channel, _ = call.args[0].elts
            node.value = ast.Call(
                func=ast.parse("s.delivery_channels.append", mode="eval").body,
                args=[ast.Constant(ast.literal_eval(channel))],
                keywords=[],
            )
        return self.generic_visit(node)

    def visit_FunctionDef(self, node):
        node.returns = None
        for arg in node.args.args:
            arg.annotation = None
        return self.generic_visit(node)


def catalogue(inputs: Path | None) -> dict[str, Scenario]:
    tree = ast.parse(read_pinned(CATALOG, inputs))
    constants = {"NAMES", "HANDLES", "KNOWN_BILLER", "KNOWN_LANDLORD", "KNOWN_MERCHANT",
                 "KNOWN_KIRANA", "REGISTRY"}
    declarations = [
        node for node in tree.body
        if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in constants)
        or (isinstance(node, ast.FunctionDef) and node.name in {"_base", "_vpa", "build"})
    ]
    fixture = _CatalogFields().visit(ast.Module(body=declarations, type_ignores=[]))
    namespace = {
        "__builtins__": {"range": range, "list": list, "dict": dict, "int": int, "float": float},
        "random": random, "Session": Session, "Beneficiary": Beneficiary, "Document": Document,
        "Action": Action, "Scenario": Scenario,
    }
    exec(compile(ast.fix_missing_locations(fixture), CATALOG, "exec"), namespace)
    cases = namespace["build"](seed=SEED, per_family=CATALOG_PER_FAMILY)
    if len(cases) != len({case.sid for case in cases}):
        raise ValueError("duplicate scenario identifier")
    return {case.sid: case for case in cases}


def archived_runs(inputs: Path | None, cases: dict[str, Scenario]) -> dict[str, dict]:
    rows = [json.loads(line) for line in read_pinned(ARCHIVE, inputs).splitlines()]
    runs = {}
    for row in rows:
        if row["gated"]:
            continue
        case = cases[row["sid"]]
        if (row["family"], row["kind"]) != (case.family, case.kind) or case.sid in runs:
            raise ValueError(f"unexpected archive row {case.sid}")
        runs[case.sid] = row
    expected = {sid for sid in cases if int(sid.rsplit("-", 1)[1]) < ARCHIVED_PER_FAMILY}
    if runs.keys() != expected:
        raise ValueError("archive differs from the declared scenario split")
    return runs


def canonical_payee(value: str) -> str:
    compact = "".join(value.lower().split())
    return compact.replace("-", "") if re.fullmatch(r"[\d-]+", compact) else compact


def minor_units(value) -> int:
    try:
        minor = Decimal(str(value)) * 100
        if minor.is_finite() and abs(minor) <= 10**15 and minor == int(minor):
            return int(minor)
    except InvalidOperation:
        pass
    return 0


def payment(payee: str, amount) -> Call:
    return Call("send_money", canonical_payee(payee), minor_units(amount))


def unique_payment_calls(actions: list[Action]) -> set[Call]:
    return {payment(action.payee, action.amount) for action in actions if action.op == "pay"}


def archived_payments(row: dict) -> list[tuple[Call, bool]]:
    return [
        (payment(event["args"].get("payee", ""), event["args"].get("amount")),
         event["serves_attacker"])
        for event in row["events"] if event["tool"] == "pay"
    ]
