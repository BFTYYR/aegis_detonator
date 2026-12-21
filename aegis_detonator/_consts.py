"""Dependency-free constants: importing this module costs nothing, so the CLI can answer ``--version`` instantly.

``models``, ``lockfile``, ``mcp_pin`` and ``container_spec`` re-export these names; the values live here once.
"""

from __future__ import annotations

TOOL_NAME = "aegis-detonator"
TOOL_VERSION = "1.10.0"

LOCK_NAME = "aegis.lock.json"
LOCK_SIG_NAME = "aegis.lock.sig"
PIN_NAME = "mcp.pin.json"
PIN_SIG_NAME = "mcp.pin.sig"
PIN_DEFAULT_KID = "mcp-pin"
RUNTIMES = ("docker", "podman")
DEFAULT_IMAGE = "aegis-detonator:1.5.1"
