"""Purple-team triage templates: one red lane and one defend lane per finding.

Recommendations are proposals only. They describe safe, in-scope follow-up work
and never embed shell commands, raw sockets or exploit steps. A human reviews
and accepts them through the API; no live action is started from here.
"""

from __future__ import annotations

from typing import Any

from core.verify import clean_text

LANES = ("red_lane", "defend_lane")

# (red title, red steps, red recheck, defend title, defend steps, defend recheck)
_TEMPLATES: dict[str, tuple[str, list[str], str, str, list[str], str]] = {
    "weak-http-headers": (
        "Corroborate weak header finding",
        [
            "Re-read the stored response headers from this finding",
            "Check whether a proxy already supplies the missing headers",
            "Record a verification verdict with the header evidence",
        ],
        "http-headers",
        "Add missing security headers",
        [
            "Set X-Content-Type-Options: nosniff at the app or reverse proxy",
            "Add X-Frame-Options or CSP frame-ancestors",
            "Remove or mask versioned Server banners",
            "Recheck the same in-scope endpoint",
        ],
        "http-headers",
    ),
    "exposed-debug-port": (
        "Confirm debug port exposure",
        [
            "Verify the port belongs to the authorized device",
            "Compare the open-port event with the agent check-in",
            "Record a verification verdict",
        ],
        "tcp-port",
        "Disable remote debug exposure",
        [
            "Turn off adb TCP/IP and other remote debug listeners",
            "Bind any required debug service to loopback",
            "Add a firewall rule for the management interface",
            "Recheck the same in-scope port",
        ],
        "tcp-port",
    ),
    "root-signal": (
        "Corroborate root signal",
        [
            "Check the stored root signal against a second agent check-in",
            "Distinguish emulator artifacts from real root indicators",
            "Record a verification verdict",
        ],
        "android-checkin",
        "Reduce root exposure",
        [
            "Remove unneeded root tooling from the production image",
            "Enable verified boot and Play Integrity where available",
            "Alert on new root indicators in future check-ins",
        ],
        "android-checkin",
    ),
    "certificate-issue": (
        "Validate certificate chain",
        [
            "Inspect the stored certificate evidence",
            "Check chain order and intermediate identifiers",
            "Record a verification verdict",
        ],
        "tls-cert",
        "Repair certificate chain",
        [
            "Install the correct intermediate certificates",
            "Remove expired or duplicate chain entries",
            "Recheck the same in-scope service",
        ],
        "tls-cert",
    ),
    "hostname-mismatch": (
        "Validate certificate names",
        [
            "Inspect the stored SAN/CN values",
            "Confirm the intended service hostname",
            "Record a verification verdict",
        ],
        "tls-cert",
        "Fix certificate names",
        [
            "Reissue the certificate with the correct SANs",
            "Retire certificates for stale hostnames",
            "Recheck the same in-scope service",
        ],
        "tls-cert",
    ),
    "drift": (
        "Corroborate configuration drift",
        [
            "Compare the drift signal with the last known baseline",
            "Look for a matching agent check-in change",
            "Record a verification verdict",
        ],
        "android-checkin",
        "Restore the approved baseline",
        [
            "Review the changed setting with its owner",
            "Restore the approved configuration",
            "Add a check-in assertion for future drift",
        ],
        "android-checkin",
    ),
}

_DEFAULT = (
    "Corroborate the finding independently",
    [
        "Re-read the stored evidence and target",
        "Look for a second in-scope signal",
        "Record a verification verdict",
    ],
    "manual-review",
    "Review and harden the affected component",
    [
        "Confirm the owner and current configuration",
        "Apply the least-privilege hardening change",
        "Recheck the same in-scope target",
    ],
    "manual-review",
)


def evidence_snippet(finding: dict[str, Any]) -> str:
    """Short, layout-safe excerpt; never trusts raw evidence verbatim."""
    text = clean_text(finding.get("evidence"), 140)
    return f' evidence: "{text}"' if text else ""


def recommendations_for(
    finding: dict[str, Any],
    verification: dict[str, Any] | None = None,
    priority: float = 0.0,
) -> list[dict[str, Any]]:
    """Build exactly two proposals: validate in red, reduce risk in defend."""
    template = _TEMPLATES.get(str(finding.get("kind", "")), _DEFAULT)
    (
        red_title, red_steps, red_recheck,
        defend_title, defend_steps, defend_recheck,
    ) = template
    target = clean_text(finding.get("target"), 120) or "target"
    snippet = evidence_snippet(finding)
    verdict = str((verification or {}).get("verdict") or "unverified")
    rationale = f"{target} · {verdict} · priority {priority:.1f}{snippet}"

    proposals = []
    for lane, title, steps, recheck_tool in (
        ("red_lane", red_title, red_steps, red_recheck),
        ("defend_lane", defend_title, defend_steps, defend_recheck),
    ):
        proposals.append(
            {
                "finding_id": int(finding["id"]),
                "engagement_id": finding.get("engagement_id"),
                "lane": lane,
                "title": title,
                "rationale": rationale,
                "steps": list(steps),
                "effort": "low",
                "owner": "phone" if lane == "red_lane" else "defender",
                "status": "proposed",
                "recheck_tool": recheck_tool,
                "priority": float(priority),
            }
        )
    return proposals
