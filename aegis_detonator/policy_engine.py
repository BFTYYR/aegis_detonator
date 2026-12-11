"""Policy-as-code: ``aegis.policy.json`` (schema ``aegis.policy/1``). A policy can only tighten a verdict.

A broken policy is never ignored: loading raises ``PolicyError`` (a ``ValueError``), which the CLI turns into exit 64.
``allowed_registries`` widens the host list used by the lockfile scanner (an explicit allow, like ``--allow-host``).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import BLOCK_PR, CAPABILITIES, SEVERITY_RANK
from .owasp_asi import ASI_CODES, asi_of

POLICY_SCHEMA = "aegis.policy/1"
FAIL_ON_VALUES = ("critical", "high", "medium")
MAX_POLICY_BYTES = 64 * 1024
_KEYS = frozenset({"schema", "fail_on", "allowed_registries", "blocked_capabilities", "require_owasp_zero",
                   "max_warn_count"})
_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:\d{1,5})?")


class PolicyError(ValueError):
    """The policy file is missing, unreadable or invalid."""


@dataclass(frozen=True)
class Policy:
    fail_on: str | None = None
    allowed_registries: frozenset[str] = frozenset()
    blocked_capabilities: frozenset[str] = frozenset()
    require_owasp_zero: frozenset[str] = frozenset()
    max_warn_count: int | None = None


def _string_list(data: dict[str, Any], key: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise PolicyError(f"policy: {key} must be a list of strings")
    return value


def parse_policy(text: str) -> Policy:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise PolicyError(f"policy: not valid JSON ({exc.__class__.__name__})") from exc
    if not isinstance(data, dict) or data.get("schema") != POLICY_SCHEMA:
        raise PolicyError(f"policy: schema must be {POLICY_SCHEMA}")
    unknown = sorted(set(data) - _KEYS)
    if unknown:
        raise PolicyError(f"policy: unknown field(s): {', '.join(unknown)}")
    fail_on = data.get("fail_on")
    if fail_on is not None and fail_on not in FAIL_ON_VALUES:
        raise PolicyError(f"policy: fail_on must be one of {', '.join(FAIL_ON_VALUES)}")
    registries = [h.strip().lower() for h in _string_list(data, "allowed_registries")]
    if not all(_HOST.fullmatch(h) for h in registries):
        raise PolicyError("policy: allowed_registries must be bare host names (no scheme or path)")
    caps = _string_list(data, "blocked_capabilities")
    if any(c not in CAPABILITIES for c in caps):
        raise PolicyError(f"policy: blocked_capabilities must be among {', '.join(CAPABILITIES)}")
    codes = _string_list(data, "require_owasp_zero")
    if any(c not in ASI_CODES for c in codes):
        raise PolicyError("policy: require_owasp_zero must use ASI01..ASI10")
    limit = data.get("max_warn_count")
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 0):
        raise PolicyError("policy: max_warn_count must be an integer >= 0")
    return Policy(fail_on, frozenset(registries), frozenset(caps), frozenset(codes), limit)


def load_policy(path: str | Path) -> Policy:
    file = Path(path)
    try:
        if file.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError("policy: file is larger than 64 KB")
        return parse_policy(file.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"policy: cannot read {file} ({exc.__class__.__name__})") from exc


def violations(findings: list[dict[str, Any]], policy: Policy) -> list[str]:
    found: list[str] = []
    if policy.fail_on is not None:
        floor = SEVERITY_RANK[policy.fail_on]
        hits = sum(1 for f in findings if SEVERITY_RANK[f["severity"]] >= floor)
        if hits:
            found.append(f"fail_on={policy.fail_on}: {hits} finding(s) at or above the threshold")
    for cap in sorted(policy.blocked_capabilities):
        hits = sum(1 for f in findings if f.get("capability") == cap)
        if hits:
            found.append(f"blocked_capabilities: {cap} ({hits} finding(s))")
    for code in sorted(policy.require_owasp_zero):
        hits = sum(1 for f in findings if code in asi_of(f["rule_id"]))
        if hits:
            found.append(f"require_owasp_zero: {code} has {hits} finding(s)")
    if policy.max_warn_count is not None:
        warns = sum(1 for f in findings if f["severity"] in ("medium", "high"))
        if warns > policy.max_warn_count:
            found.append(f"max_warn_count={policy.max_warn_count}: {warns} warning-level finding(s)")
    return found


def apply_policy(payload: dict[str, Any], policy: Policy) -> dict[str, Any]:
    """Copy of the payload with the policy result; any violation makes the verdict BLOCK_PR."""
    found = violations(payload["findings"], policy)
    result = dict(payload)
    result["policy"] = {"schema": POLICY_SCHEMA, "violations": found}
    if found:
        result["verdict"] = BLOCK_PR
        result["reasons"] = [*payload["reasons"], *(f"POLICY {item}" for item in found)]
    return result
