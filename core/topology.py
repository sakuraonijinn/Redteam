"""Build a live attack-surface graph from findings, events and device posture."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from typing import Any

from core.config import _host_of
from core.db import now as db_now
from core.scoring import (
    exposure,
    freshness,
    signal_confidence,
    verdict_from_confidence,
)

COLUMNS = {
    "paired": 0.06,
    "device": 0.18,
    "subnet": 0.32,
    "host": 0.48,
    "service": 0.64,
    "finding": 0.81,
    "control": 0.94,
}


def _paired_devices() -> list[str]:
    """Read paired device names from the launcher; tolerate no launcher/build."""
    try:
        result = subprocess.run(
            ["omalauncher", "devices"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.returncode != 0:
            return []
        data = json.loads(result.stdout or "[]")
        if not isinstance(data, list):
            return []
        return [
            str(entry.get("name") or entry.get("id"))
            for entry in data
            if isinstance(entry, dict) and (entry.get("name") or entry.get("id"))
        ]
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def _host_port(target: str) -> tuple[str | None, int | None]:
    raw = str(target).strip()
    if not raw:
        return None, None
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return None, None
        host = raw[1:end]
        suffix = raw[end + 1 :]
    else:
        host = _host_of(raw)
        suffix = raw[len(host) :]
    port: int | None = None
    if suffix.startswith(":"):
        try:
            port = int(suffix[1:])
        except ValueError:
            port = None
    return (host or None), port


class TopologyBuilder:
    def __init__(self, db: Any, config: dict[str, Any], paired: bool = True) -> None:
        self.db = db
        self.config = config
        self.paired = paired
        self._engagement_id = ""
        self._nodes: dict[str, dict[str, Any]] = {}

    def rebuild(self, engagement_id: str) -> dict[str, Any]:
        engagement = self.db.get_engagement(engagement_id)
        if not engagement:
            raise ValueError("engagement not found")
        self._engagement_id = engagement_id
        self._nodes = {}
        self.db.clear_graph(engagement_id)
        ts = db_now()

        # Authorized scope becomes the containers of the map.
        for entry in engagement["scope"]:
            self._add(
                f"subnet:{entry}", "subnet", str(entry), address=str(entry),
                meta={"scope": str(entry)}, tvs=0, first_seen=ts, last_seen=ts,
            )

        # Paired devices from the launcher (human-confirmed pairing).
        if self.paired:
            for name in _paired_devices():
                self._add(
                    f"paired:{name}", "paired", name, address=None,
                    meta={"source": "omalauncher"}, tvs=0, first_seen=ts, last_seen=ts,
                )

        # Devices that have checked in through an agent.
        for device in self.db.list_devices():
            self._add(
                f"device:{device['device_id']}", "device", str(device["device_id"]),
                address=None,
                meta={
                    "apps_count": len(device.get("app_list") or []),
                    "root_signals": device.get("root_signals") or {},
                },
                tvs=0, first_seen=device.get("first_seen") or ts,
                last_seen=device.get("last_seen") or ts,
            )

        # Hosts and services observed by scan events.
        for event in self.db.list_events_for_engagement(engagement_id):
            host, port = _host_port(event.get("target", ""))
            if not host:
                continue
            seen = event.get("ts") or ts
            subnet = self._subnet_for(host, engagement["scope"])
            host_id = f"host:{host}"
            self._add(
                host_id, "host", host, address=host,
                meta={"source": "scan_event"}, tvs=0,
                first_seen=seen, last_seen=seen,
            )
            if subnet:
                self._edge(f"subnet:{subnet}", host_id, "contains", last_seen=seen)
            if port is not None:
                service_id = f"svc:{host}:{port}"
                self._add(
                    service_id, "service", f"{host}:{port}", address=event.get("target", ""),
                    meta={"port": port}, tvs=0, first_seen=seen, last_seen=seen,
                )
                self._edge(
                    host_id, service_id, "exposes",
                    evidence_ref=f"event:{event['id']}", last_seen=seen,
                )

        # Findings annotate hosts/services and add confidence/TVS.
        for finding in self.db.list_findings(1000, engagement_id):
            verification = self.db.latest_verification(int(finding["id"]))
            confidence = self._confidence(finding, verification)
            verdict = (
                verification["verdict"]
                if verification
                else verdict_from_confidence(confidence)
            )
            tvs = self._tvs(
                finding.get("target"), confidence, engagement, finding.get("time")
            )
            finding_id = f"finding:{finding['id']}"
            self._add(
                finding_id, "finding", str(finding["kind"]),
                address=str(finding.get("target", "")),
                meta={
                    "severity": finding["severity"],
                    "evidence": finding["evidence"],
                    "confidence": round(confidence, 2),
                    "scan_id": finding.get("scan_id"),
                },
                tvs=tvs, verdict=verdict,
                first_seen=finding.get("time") or ts,
                last_seen=finding.get("time") or ts,
            )
            link = self._link_target(finding.get("target", ""), ts)
            if link:
                self._edge(
                    link, finding_id, "finding",
                    evidence_ref=f"finding:{finding['id']}",
                    weight=confidence, last_seen=finding.get("time") or ts,
                )
                # Propagate the strongest score to the host/service node.
                for node_id in (link, f"host:{_host_port(str(finding.get('target', '')))[0]}"):
                    if node_id in self._nodes and tvs > self._nodes[node_id]["tvs"]:
                        self._nodes[node_id]["tvs"] = tvs
                        self._nodes[node_id]["verdict"] = verdict

        # Recommendations become control nodes.
        for recommendation in self.db.list_recommendations(engagement_id):
            control_id = f"control:{recommendation['id']}"
            self._add(
                control_id, "control", str(recommendation["title"]),
                address=None,
                meta={
                    "lane": recommendation["lane"],
                    "effort": recommendation["effort"],
                    "status": recommendation["status"],
                },
                tvs=0, first_seen=recommendation.get("created") or ts,
                last_seen=recommendation.get("updated") or ts,
            )
            self._edge(
                f"finding:{recommendation['finding_id']}", control_id, "recommends",
                evidence_ref=f"recommendation:{recommendation['id']}",
                last_seen=recommendation.get("updated") or ts,
            )

        # Participation edges make trust provenance visible in the map.
        subnet_ids = [nid for nid, n in self._nodes.items() if n["kind"] == "subnet"]
        for node_id, node in list(self._nodes.items()):
            if node["kind"] in ("paired", "device"):
                for subnet_id in subnet_ids:
                    kind = "participates" if node["kind"] == "paired" else "checkin"
                    self._edge(node_id, subnet_id, kind, last_seen=node["last_seen"])

        self._layout()
        return self.result()

    def _add(
        self,
        node_id: str,
        kind: str,
        label: str,
        address: str | None = None,
        meta: dict[str, Any] | None = None,
        tvs: float = 0,
        verdict: str | None = None,
        first_seen: str | None = None,
        last_seen: str | None = None,
    ) -> None:
        ts = first_seen or last_seen or db_now()
        node = {
            "id": node_id,
            "kind": kind,
            "label": label,
            "address": address,
            "meta": meta or {},
            "tvs": float(tvs),
            "verdict": verdict,
            "first_seen": first_seen or ts,
            "last_seen": last_seen or ts,
        }
        self._nodes[node_id] = node
        self.db.upsert_graph_node(
            node_id, self._engagement_id, kind, label, address, meta or {},
            tvs, verdict, 0.5, 0.5, node["first_seen"], node["last_seen"],
        )

    def _edge(
        self,
        src: str,
        dst: str,
        kind: str,
        evidence_ref: str = "",
        weight: float = 1,
        first_seen: str | None = None,
        last_seen: str | None = None,
    ) -> None:
        if src not in self._nodes or dst not in self._nodes:
            return
        self.db.upsert_graph_edge(
            self._engagement_id, src, dst, kind, evidence_ref, weight,
            first_seen or self._nodes[src]["first_seen"],
            last_seen or self._nodes[dst]["last_seen"],
        )

    def _subnet_for(self, host: str, scope: list[Any]) -> str | None:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return None
        for entry in scope:
            try:
                network = ipaddress.ip_network(str(entry), strict=False)
            except ValueError:
                continue
            if address in network:
                return str(network)
        return None

    def _link_target(self, target: Any, ts: str) -> str | None:
        host, port = _host_port(str(target))
        if not host:
            return None
        if port is not None:
            service_id = f"svc:{host}:{port}"
            if service_id in self._nodes:
                return service_id
        host_id = f"host:{host}"
        if host_id not in self._nodes:
            self._add(
                host_id, "host", host, address=host,
                meta={"source": "finding"}, tvs=0, first_seen=ts, last_seen=ts,
            )
        return host_id

    def _confidence(self, finding: dict[str, Any], verification: dict[str, Any] | None) -> float:
        if verification and verification.get("confidence") is not None:
            try:
                return min(0.99, max(0.0, float(verification["confidence"])))
            except (TypeError, ValueError):
                pass
        return signal_confidence(finding)

    def _tvs(
        self,
        target: Any,
        confidence: float,
        engagement: dict[str, Any],
        timestamp: str | None = None,
    ) -> float:
        host, _ = _host_port(str(target))
        scope_valid = 1.0 if engagement.get("status") == "active" else 0.0
        score = (
            100.0 * scope_valid * exposure(host) * confidence
            * freshness(timestamp) * 0.6
        )
        return round(score, 1)

    def _layout(self) -> None:
        groups: dict[str, list[str]] = {}
        for node_id, node in self._nodes.items():
            groups.setdefault(node["kind"], []).append(node_id)
        for kind, ids in groups.items():
            ids.sort(key=lambda node_id: (-self._nodes[node_id]["tvs"], node_id))
            x = COLUMNS.get(kind, 0.5)
            for index, node_id in enumerate(ids):
                node = self._nodes[node_id]
                node["x"] = x
                node["y"] = round((index + 1) / (len(ids) + 1), 4)
                self.db.upsert_graph_node(
                    node_id, self._engagement_id, node["kind"], node["label"],
                    node["address"], node["meta"], node["tvs"], node["verdict"],
                    node["x"], node["y"], node["first_seen"], node["last_seen"],
                )

    def result(self, limit: int | None = None) -> dict[str, Any]:
        cap = int(limit or self.config.get("max_graph_nodes", 80))
        nodes = self.db.list_graph_nodes(self._engagement_id, limit=cap)
        visible = {node["id"] for node in nodes}
        edges = [
            edge for edge in self.db.list_graph_edges(self._engagement_id)
            if edge["src"] in visible and edge["dst"] in visible
        ]
        total = len(self.db.list_graph_nodes(self._engagement_id, limit=10000))
        return {
            "engagement_id": self._engagement_id,
            "nodes": nodes,
            "edges": edges,
            "meta": {
                "node_count": len(nodes),
                "edge_count": len(edges),
                "total_nodes": total,
                "truncated": total > len(nodes),
            },
        }
