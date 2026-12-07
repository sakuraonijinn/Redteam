"""Shared scoring rules for target viability and finding priority.

These functions are pure: they never open sockets or touch a target. The
topology graph and the triage layer use the same signal strengths, freshness
and exposure rules so the phone sees consistent numbers.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

from core.config import _host_of

SIGNAL_STRENGTH = {
    "exposed-debug-port": 1.0,
    "certificate-issue": 0.8,
    "hostname-mismatch": 0.8,
    "weak-http-headers": 0.6,
    "root-signal": 0.7,
    "drift": 0.5,
    "http-probe-error": 0.1,
}

SEVERITY_WEIGHT = {
    "critical": 1.0,
    "high": 0.85,
    "medium": 0.6,
    "low": 0.35,
    "info": 0.15,
}

VERDICT_WEIGHT = {
    "confirmed": 1.0,
    "likely": 0.8,
    "unconfirmed": 0.5,
    "false_positive": 0.1,
}


def _clamp(value: float) -> float:
    return min(0.99, max(0.0, value))


def signal_confidence(finding: dict[str, Any]) -> float:
    """Default confidence from the finding kind, reduced when evidence is empty."""
    base = SIGNAL_STRENGTH.get(str(finding.get("kind", "")), 0.5)
    if not str(finding.get("evidence") or "").strip():
        base *= 0.4
    return _clamp(base)


def verification_confidence(verification: dict[str, Any] | None) -> float:
    if verification and verification.get("confidence") is not None:
        try:
            return _clamp(float(verification["confidence"]))
        except (TypeError, ValueError):
            pass
    return 0.5


def freshness(timestamp: str | None) -> float:
    """Decay evidence over one week, with a floor so old data stays visible."""
    if not timestamp:
        return 0.5
    try:
        when = datetime.fromisoformat(timestamp)
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        age_hours = (datetime.now(timezone.utc) - when).total_seconds() / 3600
        return max(0.2, 1.0 - age_hours / (24 * 7))
    except ValueError:
        return 0.5


def exposure(address: str | None) -> float:
    """Loopback is least exposed; private and routable addresses score higher."""
    if not address:
        return 0.4
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return 0.4
    if addr.is_loopback:
        return 0.4
    if addr.is_private or addr.is_link_local:
        return 0.7
    return 1.0


def verdict_from_confidence(confidence: float) -> str:
    if confidence >= 0.85:
        return "confirmed"
    if confidence >= 0.60:
        return "likely"
    if confidence >= 0.30:
        return "unconfirmed"
    return "false_positive"


def priority_score(
    finding: dict[str, Any],
    verification: dict[str, Any] | None = None,
    engagement: dict[str, Any] | None = None,
) -> float:
    """Triage priority in 0..100; zero once the engagement is not active."""
    if engagement and engagement.get("status") != "active":
        return 0.0
    confidence = (
        verification_confidence(verification)
        if verification
        else signal_confidence(finding)
    )
    verdict = str(
        (verification or {}).get("verdict") or verdict_from_confidence(confidence)
    )
    severity = SEVERITY_WEIGHT.get(str(finding.get("severity", "")).lower(), 0.3)
    score = (
        100.0
        * severity
        * VERDICT_WEIGHT.get(verdict, 0.5)
        * confidence
        * freshness(finding.get("time"))
        * exposure(_host_of(str(finding.get("target", ""))))
    )
    return round(min(100.0, max(0.0, score)), 1)
