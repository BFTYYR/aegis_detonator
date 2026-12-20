"""Data schemas and the Capability Graph (standard library only)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

TOOL_NAME = "aegis-detonator"
TOOL_VERSION = "1.8.4"
GRAPH_SCHEMA = "aegis.capabilities/1"

CAPABILITIES: tuple[str, ...] = (
    "fs_read_sensitive",
    "fs_write",
    "process_exec",
    "network_egress",
    "env_secret_access",
    "install_hooks",
    "prompt_injection_signals",
)
SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
SEVERITY_RANK: dict[str, int] = {name: rank for rank, name in enumerate(SEVERITIES)}
MEDIUM = SEVERITY_RANK["medium"]
HIGH = SEVERITY_RANK["high"]

ALLOW = "ALLOW"
WARN = "WARN"
BLOCK_PR = "BLOCK_PR"
EXIT_CODES: dict[str, int] = {ALLOW: 0, WARN: 1, BLOCK_PR: 2}

# A capability that newly appears at medium severity or above blocks a PR.
BLOCKING_CAPABILITIES = frozenset(CAPABILITIES) - {"fs_write"}
_SECRET_READ_CAPABILITIES = frozenset({"fs_read_sensitive", "env_secret_access"})


def normalize_evidence(text: str, limit: int = 100) -> str:
    """Collapse whitespace, escape non-printable characters and cap the length."""
    collapsed = " ".join(text.split())
    safe = "".join(ch if ch.isprintable() else f"\\u{ord(ch):04x}" for ch in collapsed)
    return safe[:limit]


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    capability: str | None
    message: str
    path: str
    line: int
    evidence: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"unknown severity: {self.severity}")
        if self.capability is not None and self.capability not in CAPABILITIES:
            raise ValueError(f"unknown capability: {self.capability}")

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    @property
    def key(self) -> str:
        """Line-independent identity so a moved line is not a new finding."""
        return f"{self.rule_id}|{self.path}|{self.evidence}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "capability": self.capability,
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "evidence": self.evidence,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        try:
            return cls(
                rule_id=str(data["rule_id"]),
                severity=str(data["severity"]),
                capability=None if data.get("capability") is None else str(data["capability"]),
                message=str(data["message"]),
                path=str(data["path"]),
                line=int(data["line"]),
                evidence=str(data["evidence"]),
            )
        except (KeyError, TypeError) as exc:
            raise ValueError(f"malformed finding: {exc!r}") from exc


def exfil_chain_findings(findings: list[Finding]) -> list[Finding]:
    """One critical finding per artifact that both reads secrets and reaches the network."""
    slots: dict[str, dict[str, Finding]] = {}
    for item in findings:
        slot = slots.setdefault(item.path, {})
        if item.capability in _SECRET_READ_CAPABILITIES and item.rank >= HIGH:
            slot.setdefault("read", item)
        elif item.capability == "network_egress" and item.rank >= MEDIUM:
            slot.setdefault("net", item)
    chains: list[Finding] = []
    for path, slot in sorted(slots.items()):
        if "read" in slot and "net" in slot:
            chains.append(
                Finding(
                    rule_id="AEGIS-EXFIL-CHAIN",
                    severity="critical",
                    capability="network_egress",
                    message="Secret read and network egress in the same artifact (exfiltration chain)",
                    path=path,
                    line=slot["read"].line,
                    evidence="sensitive-read+network-egress",
                )
            )
    return chains


@dataclass
class CapabilityGraph:
    label: str
    findings: list[Finding] = field(default_factory=list)
    mcp_tools: dict[str, str] = field(default_factory=dict)

    @classmethod
    def build(
        cls, label: str, findings: list[Finding], mcp_tools: dict[str, str] | None = None
    ) -> CapabilityGraph:
        unique: dict[str, Finding] = {}
        for item in findings:
            unique.setdefault(item.key, item)
        for chain in exfil_chain_findings(list(unique.values())):
            unique.setdefault(chain.key, chain)
        ordered = sorted(unique.values(), key=lambda f: (f.path, f.line, f.rule_id, f.evidence))
        return cls(label=label, findings=ordered, mcp_tools=dict(sorted((mcp_tools or {}).items())))

    @property
    def capabilities(self) -> dict[str, list[str]]:
        return {
            cap: sorted(f.key for f in self.findings if f.capability == cap) for cap in CAPABILITIES
        }

    def level(self, capability: str) -> int:
        """Highest severity rank seen for a capability, -1 when absent."""
        return max((f.rank for f in self.findings if f.capability == capability), default=-1)

    def max_severity(self, capability: str) -> str | None:
        rank = self.level(capability)
        return None if rank < 0 else SEVERITIES[rank]

    @property
    def verdict(self) -> str:
        top = max((f.rank for f in self.findings), default=-1)
        if top >= SEVERITY_RANK["critical"]:
            return BLOCK_PR
        if top >= MEDIUM:
            return WARN
        return ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": GRAPH_SCHEMA,
            "label": self.label,
            "capabilities": self.capabilities,
            "mcp_tools": dict(self.mcp_tools),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False, indent=2) + "\n"

    @classmethod
    def from_dict(cls, data: Any) -> CapabilityGraph:
        if not isinstance(data, dict) or data.get("schema") != GRAPH_SCHEMA:
            raise ValueError(f"not an {GRAPH_SCHEMA} capability graph")
        raw_findings = data.get("findings")
        raw_tools = data.get("mcp_tools", {})
        if not isinstance(raw_findings, list) or not isinstance(raw_tools, dict):
            raise ValueError("malformed capability graph")
        findings = [Finding.from_dict(item) for item in raw_findings]
        tools = {str(k): str(v) for k, v in raw_tools.items()}
        return cls(label=str(data.get("label", "graph")), findings=findings, mcp_tools=tools)
