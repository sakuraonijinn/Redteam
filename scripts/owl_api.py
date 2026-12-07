#!/usr/bin/env python3
"""Tiny JSON CLI used by the OWL redteam-map app to read the local backend.

The app runs commands in this Arch/proot system, where 127.0.0.1:7080 is the
backend. Keeping the token read here means the OWL file never has to hold it.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BASE = os.environ.get("REDTEAM_LAB_URL", "http://127.0.0.1:7080")
TOKEN_PATH = ROOT / "data" / ".token"


def call(path: str) -> Any:
    token = os.environ.get("REDTEAM_LAB_TOKEN") or TOKEN_PATH.read_text(
        encoding="utf-8"
    ).strip()
    request = urllib.request.Request(
        BASE + path,
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        body = response.read().decode("utf-8")
        return json.loads(body) if body else {}


def active_engagement_id() -> str:
    rows = call("/engagements")
    if not isinstance(rows, list) or not rows:
        return ""
    active = [row for row in rows if row.get("status") == "active"]
    return str((active or rows)[0].get("id", ""))


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else "summary"
    value = sys.argv[2] if len(sys.argv) > 2 else ""
    try:
        if command == "engagements":
            result: Any = call("/engagements")
        elif command in ("graph", "summary"):
            engagement_id = value or active_engagement_id()
            if not engagement_id:
                result = {
                    "engagement_id": "",
                    "nodes": [], "edges": [], "meta": {"node_count": 0},
                    "kinds": {}, "verdicts": {}, "top_targets": [],
                }
            elif command == "graph":
                result = call(
                    f"/engagements/{urllib.parse.quote(engagement_id, safe='')}/topology"
                )
            else:
                result = call(
                    f"/engagements/{urllib.parse.quote(engagement_id, safe='')}"
                    "/topology/summary"
                )
        elif command == "node":
            result = (
                call(f"/topology/nodes/{urllib.parse.quote(value, safe='')}")
                if value else {}
            )
        elif command == "review":
            result = (
                call(f"/findings/{urllib.parse.quote(value, safe='')}/review")
                if value else {"error": "finding id is required"}
            )
        elif command == "triage":
            engagement_id = value or active_engagement_id()
            result = (
                call(f"/engagements/{urllib.parse.quote(engagement_id, safe='')}/triage")
                if engagement_id else {"error": "engagement id is required"}
            )
        else:
            result = {"error": f"unknown command: {command}"}
    except (OSError, ValueError, urllib.error.URLError) as exc:
        result = {"error": f"{type(exc).__name__}: {exc}"}
    print(json.dumps(result))


if __name__ == "__main__":
    main()
