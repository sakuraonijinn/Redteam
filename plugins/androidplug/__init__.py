"""androidplug: check-in and result ingestion from Android agents."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException

from core.auth import require_token


def register(app: Any, db: Any) -> None:
    router = APIRouter(
        prefix="/android",
        tags=["androidplug"],
        dependencies=[Depends(require_token)],
    )

    def device_id_from(payload: dict[str, Any]) -> str:
        if len(str(payload)) > 100_000:
            raise HTTPException(status_code=413, detail="payload too large")
        device_id = str(payload.get("device_id", "")).strip()
        if not device_id or len(device_id) > 128:
            raise HTTPException(status_code=400, detail="device_id is required (max 128 chars)")
        return device_id

    @router.post("/checkin")
    def checkin(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        device_id = device_id_from(payload)
        return db.upsert_device(
            device_id=device_id,
            apps=payload.get("apps") or payload.get("app_list") or [],
            root=payload.get("root") or payload.get("root_signals") or {},
            emulator=payload.get("emulator") or payload.get("emulator_signals") or {},
            meta=payload.get("meta") or {},
        )

    @router.post("/result")
    def result(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        device_id = device_id_from(payload)
        findings = payload.get("findings")
        if not isinstance(findings, list) or len(findings) > 1000:
            raise HTTPException(status_code=400, detail="findings must be a list (max 1000)")
        db.ensure_device(device_id)
        scan_id = payload.get("scan_id")
        engagement_id = payload.get("engagement_id")
        if engagement_id:
            engagement = db.get_engagement(str(engagement_id))
            if not engagement:
                raise HTTPException(status_code=400, detail="engagement not found")
            engagement_id = engagement["id"]
        count = db.add_findings(findings, scan_id, device_id, engagement_id)
        return {"ok": True, "device_id": device_id, "stored": count}

    @router.get("/devices")
    def devices() -> list[dict[str, Any]]:
        return db.list_devices()

    app.include_router(router)
