"""Sandbox executor and tamper-evident action log (week 6).

The sandbox is a **simulation**: it changes an in-memory model of a firewall, a host
isolation list, a user list and a ticket queue. It runs no command, opens no connection and
writes no file except the optional log path. A real executor (for instance Wazuh active
response) would implement the same ``execute`` / ``undo`` / ``describe`` methods and needs its own review.

* ``dry_run=True`` actions are recorded but change nothing; approval is what lifts ``dry_run``.
* Executing the same action twice is harmless (``already_applied``).
* Reversible actions can be undone once; the undo is itself logged.
* Every record goes to a hash-chained log: editing or deleting a middle entry is detected.
  This is tamper-evident, not tamper-proof: use write-once storage for real evidence.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Optional

from cybersoc.agents.schemas import ResponseAction

GENESIS_HASH = "0" * 64


class UndoError(ValueError):
    """The requested undo is not possible (unknown, not reversible, or already undone)."""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _digest(prev: str, seq: int, timestamp: str, record: dict[str, Any]) -> str:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(f"{prev}|{seq}|{timestamp}|{body}".encode("utf-8")).hexdigest()


class ActionLog:
    """Append-only, hash-chained list of execution records (memory, optionally mirrored to a file)."""

    def __init__(self, path: Optional[str | Path] = None) -> None:
        self.path = Path(path) if path else None
        self.entries: list[dict[str, Any]] = []
        if self.path and self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self.entries.append(json.loads(line))
            ok, bad = self.verify()
            if not ok:
                raise ValueError(f"action log is corrupted at entry {bad}")

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        prev = self.entries[-1]["hash"] if self.entries else GENESIS_HASH
        seq, timestamp = len(self.entries), _now()
        entry = {"seq": seq, "timestamp": timestamp, "record": record, "prev_hash": prev,
                 "hash": _digest(prev, seq, timestamp, record)}
        self.entries.append(entry)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
        return entry

    def verify(self) -> tuple[bool, Optional[int]]:
        """(True, None) when the chain is intact, else (False, index of the first bad entry)."""
        prev = GENESIS_HASH
        for index, entry in enumerate(self.entries):
            expected = _digest(prev, entry.get("seq"), entry.get("timestamp"), entry.get("record"))
            if entry.get("seq") != index or entry.get("prev_hash") != prev or entry.get("hash") != expected:
                return False, index
            prev = entry["hash"]
        return True, None


@dataclass
class ExecutionRecord:
    record_id: str
    alert_id: Optional[str]
    action_type: str
    target: str
    status: str                  # applied | already_applied | dry_run | undone
    effect: str
    reversible: bool
    actor: str
    timestamp: str
    environment: str = "sandbox"
    undo_of: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SandboxState:
    blocked_ips: set[str] = field(default_factory=set)
    isolated_hosts: set[str] = field(default_factory=set)
    disabled_users: set[str] = field(default_factory=set)
    tickets: dict[str, str] = field(default_factory=dict)
    log_collections: list[str] = field(default_factory=list)

    def snapshot(self) -> dict[str, Any]:
        return {"blocked_ips": sorted(self.blocked_ips), "isolated_hosts": sorted(self.isolated_hosts),
                "disabled_users": sorted(self.disabled_users), "tickets": dict(self.tickets),
                "log_collections": list(self.log_collections)}


_SET_FIELDS = {"block_ip": "blocked_ips", "isolate_host": "isolated_hosts", "disable_user": "disabled_users"}
_EFFECTS = {
    "block_ip": "IP {t} added to the sandbox firewall blocklist.",
    "isolate_host": "Host {t} moved to the sandbox isolation list.",
    "disable_user": "User {t} disabled in the sandbox directory.",
    "create_ticket": "Ticket opened for {t}.",
    "collect_logs": "Log collection requested for {t}.",
}


class SandboxExecutor:
    """In-memory executor with idempotent, reversible, logged actions."""

    kind = "sandbox"

    def __init__(self, log: Optional[ActionLog] = None) -> None:
        self.log = log or ActionLog()
        self.state = SandboxState()
        self.records: dict[str, ExecutionRecord] = {}
        self._actions: dict[str, tuple[str, str]] = {}      # record id -> (action_type, target)
        self._undone: set[str] = set()
        self._counter = 0

    # -- state transitions -------------------------------------------------
    def _apply(self, action_type: str, target: str) -> bool:
        if action_type in _SET_FIELDS:
            bucket: set[str] = getattr(self.state, _SET_FIELDS[action_type])
            if target in bucket:
                return False
            bucket.add(target)
            return True
        if action_type == "create_ticket":
            if self.state.tickets.get(target) == "open":
                return False
            self.state.tickets[target] = "open"
            return True
        self.state.log_collections.append(target)           # collect_logs
        return True

    def _revert(self, action_type: str, target: str) -> None:
        if action_type in _SET_FIELDS:
            getattr(self.state, _SET_FIELDS[action_type]).discard(target)
        elif action_type == "create_ticket":
            self.state.tickets[target] = "cancelled"

    @staticmethod
    def _reversible(action_type: str) -> bool:
        return action_type != "collect_logs"                # nothing to undo for a log collection

    # -- public API ----------------------------------------------------------
    def describe(self, action: ResponseAction) -> dict[str, Any]:
        """What executing this action would do, shown to the approver before they decide."""
        return {"effect": _EFFECTS[action.action_type].format(t=action.target),
                "reversible": self._reversible(action.action_type), "environment": "sandbox"}

    def _record(self, action_type: str, alert_id: Optional[str], target: str, status: str, effect: str,
                reversible: bool, actor: str, undo_of: Optional[str] = None) -> ExecutionRecord:
        self._counter += 1
        record = ExecutionRecord(record_id=f"exec-{self._counter:04d}", alert_id=alert_id, action_type=action_type,
                                 target=target, status=status, effect=effect, reversible=reversible,
                                 actor=actor, timestamp=_now(), undo_of=undo_of)
        self.records[record.record_id] = record
        self._actions[record.record_id] = (action_type, target)
        self.log.append(record.to_dict())
        return record

    def execute(self, action: ResponseAction, actor: str = "system") -> ExecutionRecord:
        if not isinstance(action, ResponseAction):
            raise TypeError("the executor only accepts validated ResponseAction objects")
        info = self.describe(action)
        if action.dry_run:
            return self._record(action.action_type, action.alert_id, action.target, "dry_run",
                                "(dry run) " + info["effect"], False, actor)
        changed = self._apply(action.action_type, action.target)
        if changed:
            return self._record(action.action_type, action.alert_id, action.target, "applied",
                                info["effect"], info["reversible"], actor)
        return self._record(action.action_type, action.alert_id, action.target, "already_applied",
                            "Already in place: " + info["effect"], False, actor)

    def undo(self, record_id: str, actor: str) -> ExecutionRecord:
        record = self.records.get(record_id)
        if record is None:
            raise UndoError(f"unknown record {record_id!r}")
        if record.status != "applied" or not record.reversible:
            raise UndoError(f"record {record_id} cannot be undone (status {record.status}, "
                            f"reversible={record.reversible})")
        if record_id in self._undone:
            raise UndoError(f"record {record_id} was already undone")
        action_type, target = self._actions[record_id]
        self._revert(action_type, target)
        self._undone.add(record_id)
        return self._record(action_type, record.alert_id, target, "undone",
                            f"Reverted: {record.effect}", False, actor, undo_of=record_id)

    def snapshot(self) -> dict[str, Any]:
        return self.state.snapshot()

    @classmethod
    def from_log(cls, log: ActionLog) -> "SandboxExecutor":
        """Rebuild the sandbox state by replaying a verified log (after a restart)."""
        ok, bad = log.verify()
        if not ok:
            raise ValueError(f"action log is corrupted at entry {bad}")
        executor = cls(log=log)
        for entry in log.entries:
            rec = ExecutionRecord(**entry["record"])
            executor.records[rec.record_id] = rec
            executor._actions[rec.record_id] = (rec.action_type, rec.target)
            executor._counter = max(executor._counter, int(rec.record_id.split("-")[1]))
            if rec.status == "applied":
                executor._apply(rec.action_type, rec.target)
            elif rec.status == "undone" and rec.undo_of:
                executor._revert(rec.action_type, rec.target)
                executor._undone.add(rec.undo_of)
        return executor
