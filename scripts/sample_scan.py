"""Real end-to-end sample scan against a temporary local weak-header server.

Creates a throwaway engagement scoped to loopback, starts a gRPC worker
in-process, serves a deliberately weak HTTP endpoint on 127.0.0.1:8765, scans
it through the authenticated gRPC stream, and asserts that a finding was
written to the shared SQLite database. No external network is touched.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from core.config import load_config
from core.db import Database
from plugins.scannerplug.client import stream_scan
from plugins.scannerplug.worker import serve


class WeakHandler(BaseHTTPRequestHandler):
    def _reply(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "SampleServer/1.0")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b"<html><body>Powered by PHP/8.1</body></html>")

    do_GET = _reply
    do_HEAD = _reply

    def log_message(self, fmt: str, *args) -> None:
        pass


def main() -> None:
    cfg = load_config()
    address = cfg["grpc_address"]
    db = Database(cfg["db_path"])
    engagement = db.create_engagement(
        name="sample-local-scan",
        scope=["127.0.0.1/32"],
        notes="Temporary engagement for make sample",
    )

    httpd = ThreadingHTTPServer(("127.0.0.1", 8765), WeakHandler)
    server = serve(address)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    events = list(
        stream_scan(
            ["127.0.0.1:8765"],
            dry_run=False,
            rate_limit_rps=50,
            address=address,
            engagement_id=engagement["id"],
        )
    )
    summary = [e for e in events if e.get("done")]
    print(f"progress events: {len(events)}")
    for e in events:
        print(" ", e.get("stage"), "|", e.get("status"), "|", e.get("target", ""),
              "|", e.get("kind", ""), "|", e.get("evidence", ""))

    rows = db.list_findings(limit=50, engagement_id=engagement["id"])
    weak = [r for r in rows if r["kind"] == "weak-http-headers"]
    print(f"engagement findings: {len(rows)} (weak-header findings: {len(weak)})")
    assert weak, "sample scan should have stored a weak-http-headers finding"
    assert summary, "sample scan should end with a done event"

    httpd.shutdown()
    server.stop(0)
    print("SAMPLE SCAN OK")


if __name__ == "__main__":
    main()
