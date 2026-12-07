"""Thin gRPC client used by the TUI and the headless sample scan."""

from __future__ import annotations

import os
from typing import Any, Iterator

import grpc
from google.protobuf.json_format import MessageToDict

from core.auth import token as lab_token
from core.config import load_config
from plugins.scannerplug.proto import STREAM_SCAN, ScanProgress, ScanRequest


def stream_scan(
    targets: list[str],
    dry_run: bool = True,
    rate_limit_rps: float | None = None,
    connect_timeout: float | None = None,
    address: str | None = None,
    engagement_id: str | None = None,
) -> Iterator[dict[str, Any]]:
    cfg = load_config()
    address = address or os.environ.get("REDTEAM_LAB_GRPC", cfg["grpc_address"])
    rps = float(rate_limit_rps if rate_limit_rps is not None else cfg["rate_limit_rps"])
    timeout = float(connect_timeout if connect_timeout is not None else cfg["connect_timeout"])

    req = ScanRequest(
        targets=list(targets),
        dry_run=bool(dry_run),  # legacy field, ignored by the worker
        live=not bool(dry_run),  # explicit opt-in for active scanning
        engagement_id=engagement_id or "",
        rate_limit_rps=rps,
        connect_timeout=timeout,
    )
    metadata = [("authorization", f"Bearer {lab_token()}")]
    with grpc.insecure_channel(address) as channel:
        call = channel.unary_stream(
            STREAM_SCAN,
            request_serializer=ScanRequest.SerializeToString,
            response_deserializer=ScanProgress.FromString,
        )(req, timeout=300, metadata=metadata)
        for message in call:
            yield MessageToDict(message, preserving_proto_field_name=True)
