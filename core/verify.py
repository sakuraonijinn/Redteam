"""Evidence-first verification proposals for findings.

The verifier never runs a command or opens a socket. It turns a bounded,
structured payload into a stored verdict with confidence, checks and references
to evidence the backend already owns. Confirmed verdicts must cite at least one
real finding, scan event or scan from the same engagement.
"""

from __future__ import annotations

import re
from typing import Any

VERDICTS = ("confirmed", "likely", "unconfirmed", "false_positive")
METHODS = ("rules", "model", "human", "recheck")

_REF_RE = re.compile(r"^(finding|event|scan):[A-Za-z0-9_.:/-]{1,180}$")
_MAX_REFS = 20
_MAX_CHECKS = 20


def clean_text(value: Any, limit: int = 240) -> str:
    """Collapse control characters so untrusted text can't fake report layout."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value or ""))
    return " ".join(text.split())[:limit]


def _float(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def parse_checks(value: Any) -> list[dict[str, str]]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_CHECKS:
        raise ValueError(f"checks must be a list of at most {_MAX_CHECKS} items")
    checks: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("each check must be an object")
        name = clean_text(item.get("name"), 80)
        result = clean_text(item.get("result"), 40).lower()
        if not name:
            raise ValueError("check.name is required")
        if result not in ("pass", "fail", "inconclusive"):
            raise ValueError("check.result must be pass, fail or inconclusive")
        checks.append(
            {
                "name": name,
                "result": result,
                "detail": clean_text(item.get("detail"), 240),
            }
        )
    return checks


def parse_evidence_refs(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_REFS:
        raise ValueError(f"evidence_refs must be a list of at most {_MAX_REFS} items")
    refs: list[str] = []
    for item in value:
        ref = clean_text(item, 220)
        if not _REF_RE.match(ref):
            raise ValueError(
                f"invalid evidence ref {ref!r}; use finding:<id>, event:<id> or scan:<id>"
            )
        if ref not in refs:
            refs.append(ref)
    return refs


def parse_verification(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a model or human verification proposal."""
    verdict = clean_text(payload.get("verdict"), 30).lower()
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {', '.join(VERDICTS)}")

    confidence = _float(payload.get("confidence", 0.5), -1.0)
    if not 0.0 <= confidence <= 1.0:
        raise ValueError("confidence must be between 0 and 1")

    method = clean_text(payload.get("method", "model"), 40).lower()
    if method not in METHODS:
        raise ValueError(f"method must be one of {', '.join(METHODS)}")

    checks = parse_checks(payload.get("checks"))
    refs = parse_evidence_refs(payload.get("evidence_refs"))
    if verdict == "confirmed" and not refs:
        raise ValueError("a confirmed verdict requires at least one evidence_ref")

    duplicate = payload.get("duplicate_of")
    if duplicate in (None, "", 0):
        duplicate_of = None
    else:
        try:
            duplicate_of = int(duplicate)
        except (TypeError, ValueError) as exc:
            raise ValueError("duplicate_of must be a finding id") from exc
        try:
            current = int(payload.get("finding_id") or -1)
        except (TypeError, ValueError):
            current = -1
        if duplicate_of < 1 or duplicate_of == current:
            raise ValueError("duplicate_of must be a different finding id")

    return {
        "verdict": verdict,
        "confidence": round(confidence, 3),
        "method": method,
        "checks": checks,
        "evidence_refs": refs,
        "duplicate_of": duplicate_of,
        "reason": clean_text(payload.get("reason"), 600),
    }
