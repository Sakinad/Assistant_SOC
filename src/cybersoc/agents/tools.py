"""Read-only investigation tools (week 3), mocked over a small in-memory lab dataset.

The agent only talks to the ``ToolBox`` interface (``names``, ``describe``, ``call``), so the
mock can later be replaced by real backends:

* ``get_related_alerts``     -> Sakina's API / alert database (``/incidents/{id}/investigate``)
* ``search_logs``            -> Wazuh / log store
* ``lookup_ip_reputation``   -> threat-intelligence feed (Karima)
* ``get_user_activity``      -> alert database / knowledge graph

Safety rules enforced here, not in the prompt:

* an allowlist of tool names (anything else is refused);
* strict argument models (unknown fields forbidden, ranges and characters checked);
* tools never raise: failures come back as ``ToolResult(ok=False, ...)``;
* ``summary`` never embeds raw log text, so log content cannot reach later prompts through it.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

_SAFE_TEXT = re.compile(r"^[A-Za-z0-9._:@/\- ]{1,100}$")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")


# --------------------------------------------------------------------------
# Argument models
# --------------------------------------------------------------------------
class RelatedAlertsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alert_id: str = Field(min_length=1, max_length=100)
    window_minutes: int = Field(default=60, ge=1, le=1440)


class SearchLogsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str
    hostname: Optional[str] = None
    limit: int = Field(default=20, ge=1, le=50)

    @field_validator("query")
    @classmethod
    def _query(cls, value: str) -> str:
        if not _SAFE_TEXT.match(value):
            raise ValueError("query contains forbidden characters")
        return value

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and not _SAFE_NAME.match(value):
            raise ValueError("invalid hostname")
        return value


class IpReputationArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ip: str

    @field_validator("ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value.strip()))   # ValueError -> validation error


class UserActivityArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        if not _SAFE_NAME.match(value):
            raise ValueError("invalid username")
        return value


TOOL_SPECS: dict[str, tuple[type[BaseModel], str]] = {
    "get_related_alerts": (RelatedAlertsArgs, "Alerts on the same host or from the same source IP around a given alert."),
    "search_logs": (SearchLogsArgs, "Log lines containing a text, optionally on one host."),
    "lookup_ip_reputation": (IpReputationArgs, "Reputation verdict for an IP address."),
    "get_user_activity": (UserActivityArgs, "Alerts involving a user account."),
}


@dataclass
class ToolResult:
    ok: bool
    summary: str
    data: Any = None
    error: Optional[str] = None
    origin: Literal["logs", "threat_intel"] = "logs"
    facts: dict[str, Any] = field(default_factory=dict)   # structured values, e.g. rule counts


# --------------------------------------------------------------------------
# Mock dataset: the Wazuh lab scenario (SSH brute force, then login, new user, sudo)
# --------------------------------------------------------------------------
@dataclass
class LabData:
    alerts: list[dict] = field(default_factory=list)
    logs: list[dict] = field(default_factory=list)       # {"timestamp", "hostname", "message"}
    ip_reputation: dict[str, dict] = field(default_factory=dict)


def _parse_ts(ts: str) -> datetime:
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", ts.strip().replace("Z", "+00:00"))
    parsed = datetime.fromisoformat(s)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _fmt_ts(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"


def build_lab_data() -> LabData:
    base = datetime(2026, 11, 11, 20, 48, 33, 136000, tzinfo=timezone.utc)
    host, attacker, victim = "victime-ubuntu", "192.168.56.20", "192.168.56.11"
    data = LabData(ip_reputation={
        "185.220.101.5": {"verdict": "malicious", "score": 90, "note": "Tor exit node (mock data)"},
        "203.0.113.45": {"verdict": "suspicious", "score": 55, "note": "seen in scanning reports (mock data)"},
    })

    def alert(index: int, offset: float, rule_id: str, desc: str, level: int, **extra: Any) -> dict:
        moment = base + timedelta(seconds=offset)
        record = {"alert_id": f"{1794430113 + index}.{2408712 + index}", "timestamp": _fmt_ts(moment),
                  "severity": level, "rule_id": rule_id, "rule_desc": desc, "hostname": host,
                  "src_ip": None, "dst_ip": victim, "user": None, "mitre_technique": None}
        record.update(extra)
        return record

    for i in range(15):                                   # 15 failed SSH logins, 4 s apart
        data.alerts.append(alert(i, 4 * i, "5760", "sshd: authentication failed.", 5,
                                 src_ip=attacker, user="root", mitre_technique="T1110.001"))
        stamp = (base + timedelta(seconds=4 * i)).strftime("%b %d %H:%M:%S")
        data.logs.append({"timestamp": _fmt_ts(base + timedelta(seconds=4 * i)), "hostname": host,
                          "message": f"{stamp} {host} sshd[1234]: Failed password for root from {attacker} port {51244 + i} ssh2"})
    data.alerts.append(alert(15, 70, "5715", "sshd: authentication success.", 3,
                             src_ip=attacker, user="root", mitre_technique="T1078"))
    data.logs.append({"timestamp": _fmt_ts(base + timedelta(seconds=70)), "hostname": host,
                      "message": f"Nov 11 20:49:43 {host} sshd[1234]: Accepted password for root from {attacker} port 51270 ssh2"})
    data.alerts.append(alert(16, 90, "5902", "New user added to the system.", 8, mitre_technique="T1136"))
    data.logs.append({"timestamp": _fmt_ts(base + timedelta(seconds=90)), "hostname": host,
                      "message": f"Nov 11 20:50:03 {host} useradd[2201]: new user: name=hacker, UID=1001"})
    data.alerts.append(alert(17, 100, "5402", "Successful sudo to ROOT executed.", 3,
                             user="root", mitre_technique="T1548"))
    data.logs.append({"timestamp": _fmt_ts(base + timedelta(seconds=100)), "hostname": host,
                      "message": f"Nov 11 20:50:13 {host} sudo: root : COMMAND=/bin/ls"})
    # unrelated alert, other host and other source, one day earlier
    data.alerts.append({"alert_id": "1794343700.2300001", "timestamp": _fmt_ts(base - timedelta(days=1)),
                        "severity": 4, "rule_id": "31101", "rule_desc": "Web server 400 error code.",
                        "hostname": "web-01", "src_ip": "203.0.113.9", "dst_ip": "192.168.56.30",
                        "user": None, "mitre_technique": None})
    return data


# --------------------------------------------------------------------------
# Tool box
# --------------------------------------------------------------------------
class MockToolBox:
    """Read-only mocked tools. ``call`` validates the arguments and never raises."""

    source = "mock"

    def __init__(self, data: Optional[LabData] = None) -> None:
        self.data = data or build_lab_data()

    def names(self) -> list[str]:
        return list(TOOL_SPECS)

    def describe(self) -> list[dict[str, Any]]:
        return [{"name": name, "description": description, "args": list(model.model_fields)}
                for name, (model, description) in TOOL_SPECS.items()]

    def call(self, name: str, args: Optional[dict] = None) -> ToolResult:
        spec = TOOL_SPECS.get(name)
        if spec is None:
            return ToolResult(False, "tool refused", error="tool not allowed")
        try:
            parsed = spec[0].model_validate(args or {})
        except ValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(part) for part in first["loc"]) or "arguments"
            return ToolResult(False, "invalid arguments", error=f"{where}: {first['msg']}"[:200])
        try:
            return getattr(self, f"_{name}")(parsed)
        except Exception as exc:   # a tool must never crash the investigation
            return ToolResult(False, "tool error", error=str(exc)[:200])

    # -- tools ------------------------------------------------------------
    def _get_related_alerts(self, a: RelatedAlertsArgs) -> ToolResult:
        base = next((x for x in self.data.alerts if x["alert_id"] == a.alert_id), None)
        if base is None:
            return ToolResult(False, "alert not found in the mock store", error=f"unknown alert_id {a.alert_id}")
        t0, window = _parse_ts(base["timestamp"]), timedelta(minutes=a.window_minutes)
        related = [x for x in self.data.alerts
                   if x["alert_id"] != base["alert_id"]
                   and (x.get("hostname") == base.get("hostname")
                        or (base.get("src_ip") and x.get("src_ip") == base["src_ip"]))
                   and abs(_parse_ts(x["timestamp"]) - t0) <= window]
        related.sort(key=lambda x: _parse_ts(x["timestamp"]))
        if not related:
            return ToolResult(True, f"No related alert within +/-{a.window_minutes} min.", data=[])
        all_counts = Counter(str(x["rule_id"]) for x in related)
        rules = ", ".join(f"rule {rule} x{count}" for rule, count in all_counts.most_common(5))
        compact = [{k: x.get(k) for k in ("alert_id", "timestamp", "rule_id", "rule_desc", "severity")}
                   for x in related[:20]]
        return ToolResult(True, f"{len(related)} related alert(s) within +/-{a.window_minutes} min "
                                f"(same host or same source IP): {rules}.", data=compact,
                          facts={"kind": "related_alerts", "count": len(related), "rule_counts": dict(all_counts)})

    def _search_logs(self, a: SearchLogsArgs) -> ToolResult:
        needle = a.query.lower()
        hits = [x for x in self.data.logs
                if needle in x["message"].lower() and (a.hostname is None or x["hostname"] == a.hostname)]
        if not hits:
            return ToolResult(True, f"No log line matches '{a.query}'.", data=[])
        first, last = hits[0]["timestamp"], hits[-1]["timestamp"]
        return ToolResult(True, f"{len(hits)} log line(s) match '{a.query}' between {first} and {last}; "
                                f"{min(len(hits), a.limit)} returned.", data=hits[: a.limit],
                          facts={"kind": "log_search", "matches": len(hits)})

    def _lookup_ip_reputation(self, a: IpReputationArgs) -> ToolResult:
        ip = ipaddress.ip_address(a.ip)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return ToolResult(True, f"IP {a.ip}: internal address, no external reputation available.",
                              data={"verdict": "internal"}, origin="threat_intel",
                              facts={"kind": "ip_reputation", "ip": a.ip, "verdict": "internal", "score": None})
        known = self.data.ip_reputation.get(a.ip)
        if known is None:
            return ToolResult(True, f"IP {a.ip}: unknown to the reputation feed.",
                              data={"verdict": "unknown"}, origin="threat_intel",
                              facts={"kind": "ip_reputation", "ip": a.ip, "verdict": "unknown", "score": None})
        return ToolResult(True, f"IP {a.ip}: {known['verdict']} (score {known['score']}, {known['note']}).",
                          data=known, origin="threat_intel",
                          facts={"kind": "ip_reputation", "ip": a.ip, "verdict": known["verdict"], "score": known["score"]})

    def _get_user_activity(self, a: UserActivityArgs) -> ToolResult:
        mine = [x for x in self.data.alerts if x.get("user") == a.username]
        if not mine:
            return ToolResult(True, f"No alert involves user {a.username}.", data=[])
        counts = Counter(x["rule_desc"].rstrip(".") for x in mine).most_common(5)
        detail = "; ".join(f"{desc} x{count}" for desc, count in counts)
        return ToolResult(True, f"User {a.username}: {len(mine)} alert(s): {detail}.",
                          data=[{k: x.get(k) for k in ("alert_id", "timestamp", "rule_id")} for x in mine[:20]],
                          facts={"kind": "user_activity", "count": len(mine)})
