"""Bounded, scope-enforced scanner used by the gRPC worker and task manager.

Checks: live TCP host, exposed adb/emulator ports, TLS cert/hostname issues and
weak HTTP headers. Nothing outside config.allowed_subnets or the active
engagement's scope is ever contacted.
"""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import threading
import time
import uuid
from typing import Any, Callable

from core.config import _host_of, expand_targets

DEBUG_PORTS = {5037: "adb server", 5554: "emulator console", 5555: "adb tcpip"}
HTTP_PORTS = {80, 443, 8080, 8000, 8765}


def _bounded(value: Any, default: float, low: float, high: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = float(default)
    if number <= 0:
        number = float(default)
    return min(max(number, low), high)


def parse_target(target: str, config: dict[str, Any]) -> tuple[str, list[int]]:
    """Return (host, ports). An explicit :port overrides the config port list.

    Invalid explicit ports raise ValueError so the caller can reject the target.
    """
    raw = target.strip()
    if raw.startswith("["):  # bracketed IPv6, e.g. [::1]:8080
        end = raw.find("]")
        if end < 0:
            raise ValueError("unclosed IPv6 bracket")
        host = raw[1:end]
        suffix = raw[end + 1 :]
    else:
        host = _host_of(raw)
        suffix = raw[len(host) :]

    if suffix.startswith(":"):
        try:
            port = int(suffix[1:])
        except ValueError as exc:
            raise ValueError(f"invalid port in {target!r}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range in {target!r}")
        return host, [port]
    return host, [int(p) for p in config["ports"]]


class Scanner:
    def __init__(self, db: Any, config: dict[str, Any]) -> None:
        self.db = db
        self.config = config
        self._last_probe = 0.0
        self._throttle_lock = threading.Lock()

    def _throttle(self, rps: float) -> None:
        if rps <= 0:
            return
        # One global limiter: concurrent streams share this Scanner instance.
        with self._throttle_lock:
            wait = (1.0 / rps) - (time.monotonic() - self._last_probe)
            if wait > 0:
                time.sleep(wait)
            self._last_probe = time.monotonic()

    def _tcp_probe(self, host: str, port: int, timeout: float, rps: float) -> bool:
        self._throttle(rps)
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except (OSError, ValueError, OverflowError):
            return False

    def _tls_issue(self, host: str, timeout: float, rps: float) -> dict[str, str] | None:
        """Return a finding dict when TLS is absent, untrusted or mismatched."""
        self._throttle(rps)
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    return None
        except Exception as exc:
            full_trust_error = str(exc)

        # Distinguish hostname mismatch from chain/expiry failure.
        chain_ctx = ssl.create_default_context()
        chain_ctx.check_hostname = False
        try:
            with socket.create_connection((host, 443), timeout=timeout) as raw:
                with chain_ctx.wrap_socket(raw, server_hostname=host) as tls:
                    cert = tls.getpeercert() or {}
        except Exception as exc:
            return {
                "kind": "certificate-issue",
                "severity": "high",
                "evidence": f"{type(exc).__name__}: {exc}",
                "raw": {"chain_error": full_trust_error, "cert": {}},
            }

        subject = cert.get("subject", "")
        issuer = cert.get("issuer", "")
        return {
            "kind": "hostname-mismatch",
            "severity": "medium",
            "evidence": f"hostname check failed: {full_trust_error}; subject={subject}; issuer={issuer}",
            "raw": {"chain_error": full_trust_error, "cert": cert},
        }

    def _http_header_issues(
        self, host: str, port: int, timeout: float, rps: float
    ) -> dict[str, Any] | None:
        self._throttle(rps)
        tls = port == 443
        conn = None
        try:
            if tls:
                ctx = ssl._create_unverified_context()
                conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
            try:
                conn.request("HEAD", "/", headers={"Host": host})
                resp = conn.getresponse()
                if resp.status in (405, 501):
                    conn.request("GET", "/", headers={"Host": host})
                    resp = conn.getresponse()
            except Exception:
                conn.request("GET", "/", headers={"Host": host})
                resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            body_prefix = resp.read(256).decode("utf-8", "replace") if resp.status == 200 else ""
        except Exception as exc:
            return {
                "kind": "http-probe-error",
                "severity": "info",
                "evidence": f"{type(exc).__name__}: {exc}",
                "raw": {},
            }
        finally:
            if conn is not None:
                conn.close()

        weak: list[str] = []
        if tls and not headers.get("strict-transport-security"):
            weak.append("missing Strict-Transport-Security")
        if headers.get("x-content-type-options", "").lower() != "nosniff":
            weak.append("missing X-Content-Type-Options: nosniff")
        csp = headers.get("content-security-policy", "").lower()
        if not headers.get("x-frame-options") and "frame-ancestors" not in csp:
            weak.append("missing X-Frame-Options / CSP frame-ancestors")
        server = headers.get("server", "")
        if re.search(r"\d+\.\d+", server):
            weak.append(f"versioned Server banner: {server}")
        if re.search(r"(powered by|asp\.net|php)", body_prefix, re.I):
            weak.append("stack fingerprint in body")
        if not weak:
            return None
        return {
            "kind": "weak-http-headers",
            "severity": "low",
            "evidence": "; ".join(weak),
            "raw": {"status": resp.status, "headers": headers},
        }

    def run(
        self,
        request: dict[str, Any],
        emit: Callable[[dict[str, Any]], None],
        scope: Any = None,
        cancel: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Run one scan. Default is dry-run; live scans require an engagement."""
        scan_id = str(request.get("scan_id") or uuid.uuid4())
        max_targets = int(self.config["max_targets"])
        targets = [str(t)[:256] for t in (request.get("targets") or [])][:max_targets]
        dry_run = bool(request.get("dry_run", True))
        rps = _bounded(
            request.get("rate_limit_rps"), self.config["rate_limit_rps"], 0.1,
            float(self.config["max_rate_limit_rps"]),
        )
        timeout = _bounded(
            request.get("connect_timeout"), self.config["connect_timeout"], 0.1,
            float(self.config["max_connect_timeout"]),
        )
        engagement_id = request.get("engagement_id") or None

        def progress(
            target: str,
            stage: str,
            status: str,
            severity: str = "",
            kind: str = "",
            evidence: str = "",
            done: bool = False,
        ) -> None:
            emit(
                {
                    "scan_id": scan_id,
                    "target": target,
                    "stage": stage,
                    "status": status,
                    "severity": severity,
                    "kind": kind,
                    "evidence": evidence,
                    "done": done,
                }
            )

        def finish(status: str, count: int) -> dict[str, Any]:
            self.db.finish_scan(scan_id, status, detail=f"findings={count}")
            progress("", "done", status, done=True)
            return {"scan_id": scan_id, "status": status, "findings": count}

        if not request.get("scan_id"):
            self.db.create_scan(scan_id, detail=f"targets={len(targets)} dry_run={dry_run}",
                                engagement_id=engagement_id)
        else:
            self.db.start_scan(scan_id)

        if engagement_id:
            engagement = self.db.get_engagement(str(engagement_id))
            if not engagement or engagement["status"] != "active":
                return finish("rejected", 0)
            engagement_id = engagement["id"]
        elif not dry_run:
            progress("", "authorization", "rejected", "info", "engagement-required",
                     "live scans require an active engagement; use dry_run=true for planning")
            return finish("rejected", 0)

        expanded, rejected = expand_targets(targets, self.config)
        expanded = [t for t in expanded if not t.startswith("#")]

        for target in rejected:
            progress(target, "clearlist", "rejected", "info", "outside-clearlist",
                     "target is not in allowed_subnets; skipped")

        count = 0
        for target in expanded:
            if cancel is not None and cancel.is_set():
                break

            try:
                host, ports = parse_target(target, self.config)
            except ValueError as exc:
                progress(target, "target", "rejected", "info", "invalid-target", str(exc))
                continue

            if scope is not None:
                decision = scope.check(target, engagement_id)
                allowed, reason = decision.allowed, decision.reason
            else:
                from core.config import is_allowed
                allowed = is_allowed(target, self.config)
                reason = "config clearlist"
            if not allowed:
                progress(target, "scope", "rejected", "info", "outside-scope", reason)
                continue

            if dry_run:
                progress(target, "dry-run", "planned", "info", "dry-run",
                         f"would probe ports {ports} plus tls/header checks")
                continue

            open_ports: list[int] = []
            for port in ports:
                if self._tcp_probe(host, port, timeout, rps):
                    open_ports.append(port)
                    progress(target, "tcp", "open", "info", "live-port", f"port {port} open")

            if not open_ports:
                progress(target, "tcp", "clean", "info", "no-live-host",
                         "no configured port answered")
                continue

            for port in open_ports:
                if port in DEBUG_PORTS:
                    finding = {
                        "severity": "high",
                        "kind": "exposed-debug-port",
                        "target": f"{host}:{port}",
                        "evidence": f"{DEBUG_PORTS[port]} reachable on {host}:{port}",
                        "raw": {"port": port},
                    }
                    self.db.add_findings([finding], scan_id, engagement_id=engagement_id)
                    progress(target, "debug-port", "finding", finding["severity"],
                             finding["kind"], finding["evidence"])
                    count += 1

                if port in HTTP_PORTS:
                    issue = self._http_header_issues(host, port, timeout, rps)
                    if issue:
                        finding = dict(issue, target=f"{host}:{port}")
                        self.db.add_findings([finding], scan_id, engagement_id=engagement_id)
                        progress(target, "http-headers", "finding", finding["severity"],
                                 finding["kind"], finding["evidence"])
                        count += 1

            if 443 in open_ports:
                issue = self._tls_issue(host, timeout, rps)
                if issue:
                    finding = dict(issue, target=f"{host}:443")
                    self.db.add_findings([finding], scan_id, engagement_id=engagement_id)
                    progress(target, "tls", "finding", finding["severity"],
                             finding["kind"], finding["evidence"])
                    count += 1

        if cancel is not None and cancel.is_set():
            return finish("cancelled", count)
        return finish("dry-run" if dry_run else "completed", count)
