"""JSON/CSV/markdown export of findings from the shared SQLite database."""

from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path
from typing import Any

from core.db import Database

FIELDS = (
    "id", "time", "severity", "kind", "target", "evidence",
    "scan_id", "engagement_id", "device_id",
)

# Spreadsheet programs evaluate cells beginning with these characters.
_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value: Any) -> Any:
    if isinstance(value, str) and value.startswith(_DANGEROUS):
        return "'" + value
    return value


def export_json(db: Database, limit: int = 1000, engagement_id: str | None = None) -> str:
    rows = db.list_findings(limit, engagement_id)
    return json.dumps(
        {"count": len(rows), "findings": rows}, indent=2, ensure_ascii=False
    )


def export_csv(db: Database, limit: int = 1000, engagement_id: str | None = None) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=FIELDS, extrasaction="ignore")
    writer.writeheader()
    for row in db.list_findings(limit, engagement_id):
        writer.writerow(
            {key: _csv_safe(row.get(key, "")) for key in FIELDS}
        )
    return buf.getvalue()


def export_markdown(db: Database, engagement: dict[str, Any], limit: int = 1000) -> str:
    """Human-readable report for one engagement."""
    rows = db.list_findings(limit, engagement["id"])
    lines = [
        f"# {engagement['name']}",
        "",
        f"- Engagement ID: `{engagement['id']}`",
        f"- Status: {engagement['status']}",
        f"- Scope: {', '.join(engagement['scope']) or 'none'}",
        f"- Created: {engagement['created']}",
        f"- Findings: {len(rows)}",
        "",
        "| Severity | Kind | Target | Evidence | Time |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        evidence = str(row["evidence"]).replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {row['severity']} | {row['kind']} | {row['target']} | {evidence} | {row['time']} |"
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description="Export redteam-lab findings")
    ap.add_argument("--format", choices=("json", "csv"), required=True)
    ap.add_argument("--out", help="output file; defaults to stdout")
    ap.add_argument("--limit", type=int, default=1000)
    ap.add_argument("--engagement", help="only findings from this engagement")
    args = ap.parse_args()

    db = Database()
    text = (
        export_json(db, args.limit, args.engagement)
        if args.format == "json"
        else export_csv(db, args.limit, args.engagement)
    )
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
