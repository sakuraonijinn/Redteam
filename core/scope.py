"""Central scope guard: every action is checked against config and engagement."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Any

from core.config import _host_of, is_allowed


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str


class ScopeGuard:
    """Two-layer scope: global config clearlist AND active engagement scope."""

    def __init__(self, db: Any, config: dict[str, Any]) -> None:
        self.db = db
        self.config = config

    def _engagement_scope(self, engagement_id: str | None) -> list[ipaddress._BaseNetwork] | None:
        if not engagement_id:
            return None
        row = self.db.get_engagement(engagement_id)
        if not row or row.get("status") != "active":
            return []
        networks: list[ipaddress._BaseNetwork] = []
        for entry in row["scope"]:
            try:
                networks.append(ipaddress.ip_network(str(entry), strict=False))
            except ValueError:
                continue
        return networks

    def check(self, target: str, engagement_id: str | None = None) -> ScopeDecision:
        """Return why a target is or isn't allowed. Never opens a socket."""
        host = _host_of(target)
        if not is_allowed(host, self.config):
            return ScopeDecision(False, "outside config.allowed_subnets clearlist")

        nets = self._engagement_scope(engagement_id)
        if nets is None:
            return ScopeDecision(True, "config clearlist only (no engagement)")

        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            try:
                resolved = [ipaddress.ip_address(a) for a in socket.gethostbyname_ex(host)[2]]
            except OSError:
                return ScopeDecision(False, "hostname could not be resolved")
            addr = resolved[0] if resolved else None
            if addr is None:
                return ScopeDecision(False, "hostname has no addresses")
            if not any(a in net for net in nets for a in resolved):
                return ScopeDecision(False, "resolved addresses outside engagement scope")
            return ScopeDecision(True, "in engagement scope")

        if not any(addr in net for net in nets):
            return ScopeDecision(False, "outside engagement scope")
        return ScopeDecision(True, "in engagement scope")
