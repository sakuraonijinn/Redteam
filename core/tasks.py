"""In-process task orchestration for scans started from the HTTP API."""

from __future__ import annotations

import json
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Iterator

from core.db import Database
from core.scope import ScopeGuard


class TaskManager:
    """Submit scans, persist progress to SQLite, and expose status/streams."""

    def __init__(self, db: Database, config: dict[str, Any]) -> None:
        self.db = db
        self.config = config
        self.scope = ScopeGuard(db, config)
        self._executor = ThreadPoolExecutor(
            max_workers=int(config.get("max_concurrent_tasks", 4)),
            thread_name_prefix="lab-task",
        )
        self._futures: dict[str, Future[dict[str, Any]]] = {}
        self._cancels: dict[str, threading.Event] = {}
        self._lock = threading.Lock()

    def submit(
        self,
        targets: list[str],
        dry_run: bool = True,
        engagement_id: str | None = None,
        rate_limit_rps: float | None = None,
        connect_timeout: float | None = None,
    ) -> str:
        if not isinstance(targets, list) or not targets:
            raise ValueError("targets must be a non-empty list")
        if len(targets) > int(self.config["max_targets"]):
            raise ValueError(f"too many targets (max {self.config['max_targets']})")
        if any(len(str(t)) > 256 for t in targets):
            raise ValueError("target strings must be 256 characters or fewer")

        if engagement_id:
            engagement = self.db.get_engagement(engagement_id)
            if not engagement or engagement["status"] != "active":
                raise PermissionError("engagement not found or not active")

        scan_id = str(uuid.uuid4())
        detail = json.dumps(
            {
                "targets": [str(t) for t in targets],
                "dry_run": bool(dry_run),
                "engagement_id": engagement_id,
            }
        )
        self.db.create_scan(scan_id, detail, engagement_id)

        cancel = threading.Event()
        payload: dict[str, Any] = {
            "scan_id": scan_id,
            "targets": [str(t) for t in targets],
            "dry_run": bool(dry_run),
            "engagement_id": engagement_id,
            "rate_limit_rps": rate_limit_rps,
            "connect_timeout": connect_timeout,
            "_cancel": cancel,
        }
        with self._lock:
            self._cancels[scan_id] = cancel
            self._futures[scan_id] = self._executor.submit(self._run, payload)
        return scan_id

    def _run(self, payload: dict[str, Any]) -> dict[str, Any]:
        from plugins.scannerplug.scan import Scanner

        scan_id = str(payload["scan_id"])

        def emit(event: dict[str, Any]) -> None:
            self.db.add_scan_event(
                scan_id,
                stage=event.get("stage", ""),
                status=event.get("status", ""),
                target=event.get("target", ""),
                severity=event.get("severity", ""),
                kind=event.get("kind", ""),
                evidence=event.get("evidence", ""),
                done=bool(event.get("done", False)),
            )

        self.db.start_scan(scan_id)
        try:
            result = Scanner(self.db, self.config).run(
                payload,
                emit,
                scope=self.scope,
                cancel=payload.get("_cancel"),
            )
            self.db.finish_scan(
                scan_id, result["status"], detail=f"findings={result['findings']}"
            )
            return result
        except Exception as exc:  # keep the task row honest on unexpected errors
            detail = f"{type(exc).__name__}: {exc}"
            self.db.finish_scan(scan_id, "failed", detail=detail)
            emit({"stage": "error", "status": "failed", "evidence": detail, "done": True})
            return {"scan_id": scan_id, "status": "failed", "findings": 0, "error": detail}

    def cancel(self, scan_id: str) -> bool:
        with self._lock:
            event = self._cancels.get(scan_id)
        if not event:
            return False
        event.set()
        return True

    def status(self, scan_id: str) -> dict[str, Any] | None:
        row = self.db.get_scan(scan_id)
        if not row:
            return None
        with self._lock:
            future = self._futures.get(scan_id)
        if future and future.done() and row["status"] in ("queued", "running"):
            try:
                result = future.result()
                self.db.finish_scan(
                    scan_id, result["status"], detail=f"findings={result['findings']}"
                )
                row = self.db.get_scan(scan_id)
            except Exception as exc:
                row["detail"] = str(exc)
        row["events"] = self.db.list_scan_events(scan_id)
        return row

    def stream(self, scan_id: str, timeout: float = 300.0) -> Iterator[str]:
        """Server-sent events: poll persisted progress until the task ends."""
        started = time.monotonic()
        last_id = 0
        while True:
            row = self.db.get_scan(scan_id)
            if not row:
                yield f"event: error\ndata: {json.dumps({'detail': 'unknown task'})}\n\n"
                return
            events = self.db.list_scan_events(scan_id, limit=200)
            for event in events:
                if event["id"] <= last_id:
                    continue
                last_id = event["id"]
                yield f"data: {json.dumps(event)}\n\n"
            if row["status"] not in ("queued", "running"):
                yield f"event: done\ndata: {json.dumps(row)}\n\n"
                return
            if time.monotonic() - started > timeout:
                yield f"event: error\ndata: {json.dumps({'detail': 'stream timeout'})}\n\n"
                return
            time.sleep(0.4)
