"""Runtime protobuf descriptor + gRPC method names.

Mirrors protocol.proto without requiring protoc at build time.
"""

from __future__ import annotations

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.descriptor import FieldDescriptor

PACKAGE = "redteam.scanner"
SERVICE = f"{PACKAGE}.Scanner"
STREAM_SCAN = f"/{SERVICE}/StreamScan"


def _add_field(msg, name: str, number: int, field_type: int, repeated: bool = False) -> None:
    field = msg.field.add()
    field.name = name
    field.number = number
    field.label = (
        FieldDescriptor.LABEL_REPEATED if repeated else FieldDescriptor.LABEL_OPTIONAL
    )
    field.type = field_type


def _build():
    fd = descriptor_pb2.FileDescriptorProto()
    fd.name = "protocol.proto"
    fd.package = PACKAGE
    fd.syntax = "proto3"

    req = fd.message_type.add()
    req.name = "ScanRequest"
    _add_field(req, "targets", 1, FieldDescriptor.TYPE_STRING, repeated=True)
    _add_field(req, "dry_run", 2, FieldDescriptor.TYPE_BOOL)
    _add_field(req, "rate_limit_rps", 3, FieldDescriptor.TYPE_DOUBLE)
    _add_field(req, "connect_timeout", 4, FieldDescriptor.TYPE_DOUBLE)
    _add_field(req, "live", 5, FieldDescriptor.TYPE_BOOL)
    _add_field(req, "engagement_id", 6, FieldDescriptor.TYPE_STRING)

    prog = fd.message_type.add()
    prog.name = "ScanProgress"
    _add_field(prog, "scan_id", 1, FieldDescriptor.TYPE_STRING)
    _add_field(prog, "target", 2, FieldDescriptor.TYPE_STRING)
    _add_field(prog, "stage", 3, FieldDescriptor.TYPE_STRING)
    _add_field(prog, "status", 4, FieldDescriptor.TYPE_STRING)
    _add_field(prog, "severity", 5, FieldDescriptor.TYPE_STRING)
    _add_field(prog, "kind", 6, FieldDescriptor.TYPE_STRING)
    _add_field(prog, "evidence", 7, FieldDescriptor.TYPE_STRING)
    _add_field(prog, "done", 8, FieldDescriptor.TYPE_BOOL)

    pool = descriptor_pool.DescriptorPool()
    pool.Add(fd)
    return (
        message_factory.GetMessageClass(pool.FindMessageTypeByName(f"{PACKAGE}.ScanRequest")),
        message_factory.GetMessageClass(pool.FindMessageTypeByName(f"{PACKAGE}.ScanProgress")),
    )


ScanRequest, ScanProgress = _build()

__all__ = ["PACKAGE", "SERVICE", "STREAM_SCAN", "ScanRequest", "ScanProgress"]
