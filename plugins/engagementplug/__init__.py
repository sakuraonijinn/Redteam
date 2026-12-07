"""Engagement, task and reporting API for the lab backend."""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse

from core.auth import require_token
from core.db import now as db_now
from core.export import export_markdown
from core.scope import ScopeGuard
from core.scoring import priority_score
from core.triage import LANES, recommendations_for
from core.verify import clean_text, parse_verification


def register(app: Any, db: Any) -> None:
    router = APIRouter(prefix="", tags=["engagementplug"], dependencies=[Depends(require_token)])

    def finding_or_404(finding_id: int) -> dict[str, Any]:
        finding = db.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="finding not found")
        return finding

    def engagement_for_finding(finding: dict[str, Any]) -> dict[str, Any]:
        engagement_id = finding.get("engagement_id")
        if not engagement_id:
            raise HTTPException(
                status_code=400, detail="finding has no engagement; review cannot be scoped"
            )
        engagement = db.get_engagement(str(engagement_id))
        if not engagement:
            raise HTTPException(status_code=404, detail="engagement not found")
        return engagement

    def scope_check(finding: dict[str, Any], engagement: dict[str, Any]) -> None:
        decision = ScopeGuard(db, app.state.config).check(
            str(finding.get("target", "")), engagement["id"]
        )
        if not decision.allowed:
            raise HTTPException(
                status_code=400, detail=f"finding target out of scope: {decision.reason}"
            )

    def resolve_evidence_refs(refs: list[str], engagement_id: str) -> None:
        """Only allow references to evidence this backend actually owns."""
        for ref in refs:
            kind, value = ref.split(":", 1)
            if kind in ("finding", "event"):
                try:
                    numeric = int(value)
                except ValueError as exc:
                    raise HTTPException(
                        status_code=400, detail=f"unknown evidence ref {ref}"
                    ) from exc
            if kind == "finding":
                row = db.get_finding(numeric)
                if not row or row.get("engagement_id") != engagement_id:
                    raise HTTPException(status_code=400, detail=f"unknown evidence ref {ref}")
            elif kind == "event":
                event = db.get_scan_event(numeric)
                scan = db.get_scan(event["scan_id"]) if event else None
                if not scan or scan.get("engagement_id") != engagement_id:
                    raise HTTPException(status_code=400, detail=f"unknown evidence ref {ref}")
            elif kind == "scan":
                scan = db.get_scan(value)
                if not scan or scan.get("engagement_id") != engagement_id:
                    raise HTTPException(status_code=400, detail=f"unknown evidence ref {ref}")

    @router.post("/engagements")
    def create_engagement(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        name = str(payload.get("name", "")).strip()
        scope = payload.get("scope")
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        if not isinstance(scope, list) or not scope:
            raise HTTPException(status_code=400, detail="scope must be a non-empty list")
        for entry in scope:
            try:
                ipaddress.ip_network(str(entry), strict=False)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"invalid scope entry {entry!r}") from exc
        return db.create_engagement(
            name=name,
            scope=[str(s) for s in scope],
            notes=str(payload.get("notes", "")),
        )

    @router.get("/engagements")
    def list_engagements(status: str | None = Query(default=None)) -> list[dict[str, Any]]:
        return db.list_engagements(status)

    @router.get("/engagements/{engagement_id}")
    def get_engagement(engagement_id: str) -> dict[str, Any]:
        row = db.get_engagement(engagement_id)
        if not row:
            raise HTTPException(status_code=404, detail="engagement not found")
        return row

    @router.post("/engagements/{engagement_id}/status")
    def set_status(engagement_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        try:
            row = db.set_engagement_status(engagement_id, str(payload.get("status", "")))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not row:
            raise HTTPException(status_code=404, detail="engagement not found")
        return row

    @router.post("/engagements/{engagement_id}/scan")
    def start_scan(engagement_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        targets = payload.get("targets")
        if not isinstance(targets, list) or not targets:
            raise HTTPException(status_code=400, detail="targets must be a non-empty list")
        try:
            scan_id = app.state.tasks.submit(
                targets=[str(t) for t in targets],
                dry_run=bool(payload.get("dry_run", True)),
                engagement_id=engagement_id,
                rate_limit_rps=payload.get("rate_limit_rps"),
                connect_timeout=payload.get("connect_timeout"),
            )
        except (ValueError, PermissionError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"scan_id": scan_id, "status": "queued"}

    @router.get("/engagements/{engagement_id}/report")
    def report(engagement_id: str) -> StreamingResponse:
        engagement = db.get_engagement(engagement_id)
        if not engagement:
            raise HTTPException(status_code=404, detail="engagement not found")
        text = export_markdown(db, engagement)
        return StreamingResponse(
            iter([text]),
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="{engagement_id}.md"'},
        )

    @router.get("/engagements/{engagement_id}/topology")
    def topology(engagement_id: str) -> dict[str, Any]:
        try:
            return app.state.topology.rebuild(engagement_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.post("/engagements/{engagement_id}/topology/refresh")
    def topology_refresh(engagement_id: str) -> dict[str, Any]:
        try:
            return app.state.topology.rebuild(engagement_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @router.get("/engagements/{engagement_id}/topology/summary")
    def topology_summary(engagement_id: str) -> dict[str, Any]:
        try:
            graph = app.state.topology.rebuild(engagement_id)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        kinds: dict[str, int] = {}
        verdicts: dict[str, int] = {}
        for node in graph["nodes"]:
            kinds[node["kind"]] = kinds.get(node["kind"], 0) + 1
            if node.get("verdict"):
                verdicts[node["verdict"]] = verdicts.get(node["verdict"], 0) + 1
        top = [
            {
                "id": node["id"], "label": node["label"],
                "kind": node["kind"], "tvs": node["tvs"],
            }
            for node in graph["nodes"]
            if node["kind"] in ("host", "service", "finding")
        ][:10]
        return {
            "engagement_id": engagement_id,
            "kinds": kinds,
            "verdicts": verdicts,
            "top_targets": top,
            "meta": graph["meta"],
        }

    @router.get("/topology/nodes/{node_id:path}")
    def topology_node(node_id: str) -> dict[str, Any]:
        node = db.get_graph_node(node_id)
        if not node:
            raise HTTPException(status_code=404, detail="node not found")
        all_edges = db.list_graph_edges(node["engagement_id"])
        edges = [
            edge for edge in all_edges
            if edge["src"] == node_id or edge["dst"] == node_id
        ]
        linked = {node_id}
        finding_ids: list[int] = []
        if node["kind"] == "finding" and node_id.startswith("finding:"):
            suffix = node_id.split(":", 1)[1]
            if suffix.isdigit():
                finding_ids.append(int(suffix))
        elif node["kind"] == "host":
            linked.update(
                edge["dst"] for edge in all_edges
                if edge["kind"] == "exposes" and edge["src"] == node_id
            )
        elif node["kind"] == "subnet":
            hosts = {
                edge["dst"] for edge in all_edges
                if edge["kind"] == "contains" and edge["src"] == node_id
            }
            linked.update(hosts)
            linked.update(
                edge["dst"] for edge in all_edges
                if edge["kind"] == "exposes" and edge["src"] in hosts
            )
        finding_ids.extend([
            int(edge["evidence_ref"].split(":", 1)[1])
            for edge in all_edges
            if edge["src"] in linked
            and edge["evidence_ref"].startswith("finding:")
            and edge["evidence_ref"].split(":", 1)[1].isdigit()
        ])
        findings = [
            row for row in db.list_findings(1000, node["engagement_id"])
            if row["id"] in finding_ids
        ]
        recommendations = [
            row for row in db.list_recommendations(engagement_id=node["engagement_id"])
            if row["finding_id"] in finding_ids
        ]
        return {
            "node": node,
            "edges": edges,
            "findings": findings,
            "recommendations": recommendations,
        }

    @router.get("/findings/{finding_id}/review")
    def finding_review(finding_id: int) -> dict[str, Any]:
        finding = finding_or_404(finding_id)
        engagement = engagement_for_finding(finding)
        verification = db.latest_verification(finding_id)
        decision = ScopeGuard(db, app.state.config).check(
            str(finding.get("target", "")), engagement["id"]
        )
        return {
            "finding": finding,
            "verification": verification,
            "recommendations": db.list_recommendations(finding_id=finding_id),
            "priority": priority_score(finding, verification, engagement),
            "scope": {"allowed": decision.allowed, "reason": decision.reason},
        }

    @router.post("/findings/{finding_id}/verification")
    def propose_verification(
        finding_id: int, payload: dict[str, Any] = Body(...)
    ) -> dict[str, Any]:
        finding = finding_or_404(finding_id)
        engagement = engagement_for_finding(finding)
        scope_check(finding, engagement)
        try:
            data = parse_verification({**payload, "finding_id": finding_id})
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        resolve_evidence_refs(data["evidence_refs"], engagement["id"])
        if data["duplicate_of"] is not None:
            duplicate = db.get_finding(data["duplicate_of"])
            if not duplicate or duplicate.get("engagement_id") != engagement["id"]:
                raise HTTPException(status_code=400, detail="duplicate_of must be in the same engagement")
        db.add_verification(
            finding_id,
            data["verdict"],
            data["confidence"],
            method=data["method"],
            scan_id=finding.get("scan_id"),
            engagement_id=engagement["id"],
            checks=data["checks"],
            evidence_refs=data["evidence_refs"],
            duplicate_of=data["duplicate_of"],
            reason=data["reason"],
        )
        verification = db.latest_verification(finding_id)
        return {
            "finding_id": finding_id,
            "verification": verification,
            "priority": priority_score(finding, verification, engagement),
        }

    @router.post("/findings/{finding_id}/triage")
    def propose_triage(
        finding_id: int, payload: dict[str, Any] | None = Body(default=None)
    ) -> dict[str, Any]:
        finding = finding_or_404(finding_id)
        engagement = engagement_for_finding(finding)
        scope_check(finding, engagement)
        verification = db.latest_verification(finding_id)
        priority = priority_score(finding, verification, engagement)
        existing = db.list_recommendations(finding_id=finding_id)
        force = bool((payload or {}).get("force"))
        if existing and not force:
            return {
                "created": [],
                "recommendations": existing,
                "priority": priority,
                "note": "already triaged; pass force=true to add another pair",
            }
        if engagement["status"] != "active":
            raise HTTPException(status_code=400, detail="new triage requires an active engagement")
        created: list[dict[str, Any]] = []
        for proposal in recommendations_for(finding, verification, priority):
            rec_id = db.add_recommendation(proposal)
            row = db.get_recommendation(rec_id)
            if row:
                created.append(row)
        return {
            "created": created,
            "recommendations": db.list_recommendations(finding_id=finding_id),
            "priority": priority,
        }

    @router.get("/engagements/{engagement_id}/triage")
    def engagement_triage(engagement_id: str) -> dict[str, Any]:
        engagement = db.get_engagement(engagement_id)
        if not engagement:
            raise HTTPException(status_code=404, detail="engagement not found")
        items: list[dict[str, Any]] = []
        for finding in db.list_findings(1000, engagement_id):
            verification = db.latest_verification(int(finding["id"]))
            items.append(
                {
                    "finding": finding,
                    "verification": verification,
                    "recommendations": db.list_recommendations(finding_id=int(finding["id"])),
                    "priority": priority_score(finding, verification, engagement),
                }
            )
        items.sort(key=lambda item: -item["priority"])
        return {
            "engagement_id": engagement_id,
            "count": len(items),
            "lanes": list(LANES),
            "items": items,
        }

    @router.post("/recommendations/{recommendation_id}/status")
    def set_recommendation_status(
        recommendation_id: int, payload: dict[str, Any] = Body(...)
    ) -> dict[str, Any]:
        rec = db.get_recommendation(recommendation_id)
        if not rec:
            raise HTTPException(status_code=404, detail="recommendation not found")
        finding = finding_or_404(int(rec["finding_id"]))
        engagement = engagement_for_finding(finding)
        scope_check(finding, engagement)
        status = clean_text(payload.get("status"), 30).lower()
        allowed = ("proposed", "accepted", "deferred", "recheck", "closed")
        if status not in allowed:
            raise HTTPException(
                status_code=400, detail=f"status must be one of {', '.join(allowed)}"
            )
        if status in ("accepted", "recheck") and engagement["status"] != "active":
            raise HTTPException(status_code=400, detail="live review requires an active engagement")
        row = db.update_recommendation(
            recommendation_id,
            status=status,
            closed_at=db_now() if status == "closed" else None,
        )
        return row  # type: ignore[return-value]

    @router.post("/recommendations/{recommendation_id}/recheck")
    def record_recheck(
        recommendation_id: int, payload: dict[str, Any] = Body(...)
    ) -> dict[str, Any]:
        rec = db.get_recommendation(recommendation_id)
        if not rec:
            raise HTTPException(status_code=404, detail="recommendation not found")
        finding = finding_or_404(int(rec["finding_id"]))
        engagement = engagement_for_finding(finding)
        scope_check(finding, engagement)
        if engagement["status"] != "active":
            raise HTTPException(status_code=400, detail="recheck requires an active engagement")
        scan_id = clean_text(payload.get("scan_id"), 120) or None
        evidence = clean_text(payload.get("evidence"), 600)
        status = clean_text(payload.get("status"), 30).lower() or "recheck"
        if status not in ("recheck", "closed"):
            raise HTTPException(status_code=400, detail="status must be recheck or closed")
        if not scan_id and not evidence:
            raise HTTPException(status_code=400, detail="recheck needs a scan_id or evidence")
        if scan_id:
            scan = db.get_scan(scan_id)
            if not scan or scan.get("engagement_id") != engagement["id"]:
                raise HTTPException(status_code=400, detail="scan_id must belong to this engagement")
        return db.update_recommendation(
            recommendation_id,
            status=status,
            recheck_scan_id=scan_id,
            recheck_evidence=evidence,
            closed_at=db_now() if status == "closed" else None,
        )  # type: ignore[return-value]

    @router.get("/tasks/{scan_id}")
    def task_status(scan_id: str) -> dict[str, Any]:
        row = app.state.tasks.status(scan_id)
        if not row:
            raise HTTPException(status_code=404, detail="task not found")
        return row

    @router.post("/tasks/{scan_id}/cancel")
    def cancel_task(scan_id: str) -> dict[str, Any]:
        ok = app.state.tasks.cancel(scan_id)
        if not ok:
            raise HTTPException(status_code=404, detail="task not found")
        return {"scan_id": scan_id, "cancelled": True}

    @router.get("/tasks/{scan_id}/stream")
    def task_stream(scan_id: str) -> StreamingResponse:
        if not db.get_scan(scan_id):
            raise HTTPException(status_code=404, detail="task not found")
        return StreamingResponse(
            app.state.tasks.stream(scan_id), media_type="text/event-stream"
        )

    app.include_router(router)
