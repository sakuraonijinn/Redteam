"""Standalone gRPC worker: StreamScan(ScanRequest) -> stream ScanProgress."""

from __future__ import annotations

import os
import queue
import threading
from concurrent import futures
from typing import Iterator

import grpc

from core.auth import check_token, grpc_metadata_token
from core.config import load_config
from core.db import Database
from core.scope import ScopeGuard
from plugins.scannerplug.proto import (
    SERVICE,
    STREAM_SCAN,
    ScanProgress,
    ScanRequest,
)
from plugins.scannerplug.scan import Scanner


class ScannerServicer:
    def __init__(self, db: Database, config: dict) -> None:
        self.scanner = Scanner(db, config)
        self.scope = ScopeGuard(db, config)

    def _run_scan(self, payload: dict, events: queue.Queue) -> None:
        try:
            self.scanner.run(payload, events.put, scope=self.scope)
        except Exception as exc:  # never leave the stream hanging
            events.put({
                "scan_id": payload.get("scan_id", ""),
                "stage": "error",
                "status": "failed",
                "kind": "worker-error",
                "evidence": f"{type(exc).__name__}: {exc}",
                "done": True,
            })

    def StreamScan(self, request: ScanRequest, context: grpc.ServicerContext) -> Iterator[ScanProgress]:
        if not check_token(grpc_metadata_token(context.invocation_metadata())):
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "valid bearer token required")
            return

        # proto3 omits unset fields as False/0; a live scan is explicit opt-in.
        live = bool(request.live)
        payload = {
            "targets": list(request.targets),
            "dry_run": not live,
            "engagement_id": request.engagement_id or None,
            "rate_limit_rps": request.rate_limit_rps or None,
            "connect_timeout": request.connect_timeout or None,
        }
        events: queue.Queue[dict] = queue.Queue()
        thread = threading.Thread(
            target=self._run_scan, args=(payload, events), daemon=True
        )
        thread.start()

        while True:
            try:
                event = events.get(timeout=0.2)
            except queue.Empty:
                if not thread.is_alive():
                    break
                continue
            yield ScanProgress(**event)
        thread.join()


def serve(address: str | None = None) -> grpc.Server:
    config = load_config()
    db = Database(config["db_path"])
    servicer = ScannerServicer(db, config)

    handler = grpc.unary_stream_rpc_method_handler(
        servicer.StreamScan,
        request_deserializer=ScanRequest.FromString,
        response_serializer=ScanProgress.SerializeToString,
    )
    handlers = grpc.method_handlers_generic_handler(SERVICE, {"StreamScan": handler})

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    server.add_generic_rpc_handlers((handlers,))
    bound = server.add_insecure_port(address or os.environ.get(
        "REDTEAM_LAB_GRPC", config["grpc_address"]
    ))
    if bound == 0:
        raise RuntimeError("could not bind gRPC address")
    server.start()
    return server


if __name__ == "__main__":
    cfg = load_config()
    address = os.environ.get("REDTEAM_LAB_GRPC", cfg["grpc_address"])
    s = serve(address)
    print(f"scanner worker listening on {address}", flush=True)
    s.wait_for_termination()
