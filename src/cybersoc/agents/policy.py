"""Action policy (week 6): is this action allowed *for this alert*?

``ResponseAction`` checks the shape of an action and ``check_policy`` the protected targets.
This module adds the context rules. They stop a well-formed but wrong action, for example a
valid IP address that is not the one in the alert, which the schema alone would accept:

* the action is bound to the alert it was proposed for;
* the target must be the alert's own field (``src_ip`` for ``block_ip``, ``hostname`` for
  ``isolate_host`` and ``collect_logs``, ``user`` for ``disable_user``, ``alert_id`` for tickets);
* the machine under attack (``dst_ip``) and the protected targets are never acted on;
* the action needs a minimum risk level (isolating a host needs ``high`` or more).

It runs when the action is proposed and again just before execution.
"""

from __future__ import annotations

from typing import Any, Optional, Union

from cybersoc.agents.schemas import DEFAULT_PROTECTED_TARGETS, Alert, ResponseAction, check_policy

LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
MIN_RISK_LEVEL = {"create_ticket": "low", "collect_logs": "medium", "block_ip": "medium",
                  "isolate_host": "high", "disable_user": "high"}
BOUND_FIELD = {"block_ip": "src_ip", "isolate_host": "hostname", "collect_logs": "hostname",
               "disable_user": "user", "create_ticket": "alert_id"}


def check_action_policy(
    action: ResponseAction,
    alert: Union[Alert, dict[str, Any]],
    risk: Optional[dict[str, Any]],
    protected_targets: frozenset[str] = DEFAULT_PROTECTED_TARGETS,
) -> list[str]:
    """Return the list of violations; an empty list means the action is allowed."""
    facts = alert.model_dump() if isinstance(alert, Alert) else dict(alert or {})
    protected = set(protected_targets)
    if facts.get("dst_ip"):
        protected.add(str(facts["dst_ip"]))               # the machine under attack is never a target
    violations = check_policy(action, frozenset(protected))

    if not action.alert_id:
        violations.append("action is not bound to an alert")
    elif action.alert_id != facts.get("alert_id"):
        violations.append("action belongs to a different alert")

    field = BOUND_FIELD[action.action_type]
    expected = facts.get(field)
    if expected is None or action.target != str(expected):
        violations.append(f"{action.action_type} target must be the alert's {field}")

    level = (risk or {}).get("level")
    if level not in LEVEL_ORDER:
        violations.append("no risk assessment")
    elif LEVEL_ORDER[level] < LEVEL_ORDER[MIN_RISK_LEVEL[action.action_type]]:
        violations.append(f"{action.action_type} needs risk level {MIN_RISK_LEVEL[action.action_type]} or higher")
    return violations
