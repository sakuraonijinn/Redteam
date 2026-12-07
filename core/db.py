"""Shared SQLite storage for engagements, devices, tasks, findings and events."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from core.config import ROOT, load_config

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS engagements (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    scope      TEXT NOT NULL DEFAULT '[]',
    notes      TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'active',
    created    TEXT NOT NULL,
    started    TEXT,
    ended      TEXT
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    app_list   TEXT NOT NULL DEFAULT '[]',
    root_signals     TEXT NOT NULL DEFAULT '{}',
    emulator_signals TEXT NOT NULL DEFAULT '{}',
    meta       TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id       TEXT PRIMARY KEY,
    engagement_id TEXT,
    started       TEXT NOT NULL,
    finished      TEXT,
    status        TEXT NOT NULL,
    detail        TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS scan_events (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id  TEXT NOT NULL,
    ts       TEXT NOT NULL,
    stage    TEXT NOT NULL DEFAULT '',
    status   TEXT NOT NULL DEFAULT '',
    target   TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    kind     TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    done     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       TEXT,
    engagement_id TEXT,
    device_id     TEXT,
    time          TEXT NOT NULL,
    severity      TEXT NOT NULL,
    kind          TEXT NOT NULL,
    target        TEXT NOT NULL,
    evidence      TEXT NOT NULL,
    raw           TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY(scan_id) REFERENCES scans(scan_id) ON DELETE SET NULL,
    FOREIGN KEY(device_id) REFERENCES devices(device_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS verifications (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id    INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    scan_id       TEXT,
    engagement_id TEXT,
    verdict       TEXT NOT NULL,
    confidence    REAL NOT NULL,
    method        TEXT NOT NULL DEFAULT 'rules',
    checks        TEXT NOT NULL DEFAULT '[]',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    duplicate_of  INTEGER,
    reason        TEXT NOT NULL DEFAULT '',
    created       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recommendations (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id    INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    engagement_id TEXT,
    lane          TEXT NOT NULL DEFAULT 'hardening',
    title         TEXT NOT NULL,
    rationale     TEXT NOT NULL DEFAULT '',
    steps         TEXT NOT NULL DEFAULT '[]',
    effort        TEXT NOT NULL DEFAULT 'low',
    owner         TEXT NOT NULL DEFAULT 'phone',
    status        TEXT NOT NULL DEFAULT 'proposed',
    priority      REAL NOT NULL DEFAULT 0,
    recheck_tool  TEXT,
    recheck_scan_id TEXT,
    recheck_evidence TEXT NOT NULL DEFAULT '',
    created       TEXT NOT NULL,
    updated       TEXT NOT NULL,
    closed_at     TEXT
);

CREATE TABLE IF NOT EXISTS graph_nodes (
    id            TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    kind          TEXT NOT NULL,
    label         TEXT NOT NULL,
    address       TEXT,
    meta          TEXT NOT NULL DEFAULT '{}',
    tvs           REAL NOT NULL DEFAULT 0,
    verdict       TEXT,
    x             REAL NOT NULL DEFAULT 0.5,
    y             REAL NOT NULL DEFAULT 0.5,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS graph_edges (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL,
    src           TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    dst           TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL,
    evidence_ref  TEXT NOT NULL DEFAULT '',
    weight        REAL NOT NULL DEFAULT 1,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    UNIQUE(engagement_id, src, dst, kind, evidence_ref)
);

CREATE VIEW IF NOT EXISTS finding_review AS
SELECT f.*, v.verdict, v.confidence, v.method, v.checks,
       v.evidence_refs, v.duplicate_of, v.reason AS review_reason,
       v.created AS reviewed_at
FROM findings f
LEFT JOIN verifications v ON v.id = (
    SELECT id FROM verifications
    WHERE finding_id = f.id ORDER BY id DESC LIMIT 1
);

CREATE INDEX IF NOT EXISTS idx_findings_time ON findings(time);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_events_scan ON scan_events(scan_id, id);
CREATE INDEX IF NOT EXISTS idx_graph_nodes_engagement ON graph_nodes(engagement_id);
CREATE INDEX IF NOT EXISTS idx_graph_edges_engagement ON graph_edges(engagement_id);
"""

# Columns added after the original schema; applied to existing databases too.
_EXTRA_COLUMNS = {
    "scans": {"engagement_id": "TEXT"},
    "findings": {"engagement_id": "TEXT"},
    "recommendations": {
        "priority": "REAL NOT NULL DEFAULT 0",
        "recheck_evidence": "TEXT NOT NULL DEFAULT ''",
    },
}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    """Small sqlite3 wrapper; every call opens its own connection (WAL mode)."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        if path is None:
            path = load_config()["db_path"]
        p = Path(path)
        if not p.is_absolute():
            p = ROOT / p
        p.parent.mkdir(parents=True, exist_ok=True)
        self.path = str(p)
        with self._conn() as conn:
            conn.executescript(SCHEMA)
            for table, columns in _EXTRA_COLUMNS.items():
                present = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
                for column, declaration in columns.items():
                    if column not in present:
                        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self._conn() as conn:
            cur = conn.execute(sql, params)
            return int(cur.lastrowid or 0)

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._conn() as conn:
            return [dict(row) for row in conn.execute(sql, params).fetchall()]

    # ---------- engagements ----------
    def create_engagement(
        self,
        name: str,
        scope: list[Any],
        notes: str = "",
        engagement_id: str | None = None,
    ) -> dict[str, Any]:
        eid = engagement_id or str(uuid.uuid4())
        ts = now()
        self.execute(
            """INSERT INTO engagements
               (id, name, scope, notes, status, created, started)
               VALUES (?,?,?,?,?,?,?)""",
            (eid, name, json.dumps(scope or []), notes, "active", ts, ts),
        )
        return self.get_engagement(eid)  # type: ignore[return-value]

    def list_engagements(self, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self.query(
                "SELECT * FROM engagements WHERE status=? ORDER BY created DESC", (status,)
            )
        else:
            rows = self.query("SELECT * FROM engagements ORDER BY created DESC")
        for row in rows:
            try:
                row["scope"] = json.loads(row["scope"])
            except (ValueError, TypeError):
                row["scope"] = []
        return rows

    def get_engagement(self, engagement_id: str) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM engagements WHERE id=?", (engagement_id,))
        if not rows:
            return None
        row = rows[0]
        try:
            row["scope"] = json.loads(row["scope"])
        except (ValueError, TypeError):
            row["scope"] = []
        return row

    def set_engagement_status(self, engagement_id: str, status: str) -> dict[str, Any] | None:
        if status not in ("active", "paused", "closed"):
            raise ValueError("status must be active, paused or closed")
        ended = now() if status == "closed" else None
        self.execute(
            "UPDATE engagements SET status=?, ended=COALESCE(?, ended) WHERE id=?",
            (status, ended, engagement_id),
        )
        return self.get_engagement(engagement_id)

    # ---------- devices ----------
    def upsert_device(
        self,
        device_id: str,
        apps: list[Any] | None = None,
        root: dict[str, Any] | None = None,
        emulator: dict[str, Any] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts = now()
        apps_j = json.dumps(apps or [])
        root_j = json.dumps(root or {})
        emu_j = json.dumps(emulator or {})
        meta_j = json.dumps(meta or {})
        with self._conn() as conn:
            row = conn.execute(
                "SELECT first_seen FROM devices WHERE device_id=?", (device_id,)
            ).fetchone()
            first = row["first_seen"] if row else ts
            conn.execute(
                """INSERT INTO devices
                   (device_id, first_seen, last_seen, app_list, root_signals,
                    emulator_signals, meta)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(device_id) DO UPDATE SET
                     last_seen=excluded.last_seen,
                     app_list=excluded.app_list,
                     root_signals=excluded.root_signals,
                     emulator_signals=excluded.emulator_signals,
                     meta=excluded.meta""",
                (device_id, first, ts, apps_j, root_j, emu_j, meta_j),
            )
        return {"device_id": device_id, "first_seen": first, "last_seen": ts}

    def ensure_device(self, device_id: str) -> None:
        """Insert a stub device only if missing; never overwrite existing data."""
        ts = now()
        with self._conn() as conn:
            conn.execute(
                """INSERT OR IGNORE INTO devices
                   (device_id, first_seen, last_seen) VALUES (?, ?, ?)""",
                (device_id, ts, ts),
            )

    def list_devices(self) -> list[dict[str, Any]]:
        rows = self.query("SELECT * FROM devices ORDER BY last_seen DESC")
        for row in rows:
            for key in ("app_list", "root_signals", "emulator_signals", "meta"):
                try:
                    row[key] = json.loads(row[key])
                except (ValueError, TypeError):
                    pass
        return rows

    # ---------- scans / tasks ----------
    def create_scan(self, scan_id: str, detail: str = "", engagement_id: str | None = None) -> None:
        self.execute(
            """INSERT OR REPLACE INTO scans
               (scan_id, engagement_id, started, status, detail) VALUES (?,?,?,?,?)""",
            (scan_id, engagement_id, now(), "queued", detail),
        )

    def start_scan(self, scan_id: str) -> None:
        self.execute("UPDATE scans SET status='running' WHERE scan_id=?", (scan_id,))

    def finish_scan(self, scan_id: str, status: str, detail: str = "") -> None:
        self.execute(
            "UPDATE scans SET finished=?, status=?, detail=? WHERE scan_id=?",
            (now(), status, detail, scan_id),
        )

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM scans WHERE scan_id=?", (scan_id,))
        return rows[0] if rows else None

    def list_scans(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.query(
            "SELECT * FROM scans ORDER BY started DESC LIMIT ?", (limit,)
        )

    def add_scan_event(
        self,
        scan_id: str,
        stage: str = "",
        status: str = "",
        target: str = "",
        severity: str = "",
        kind: str = "",
        evidence: str = "",
        done: bool = False,
    ) -> None:
        self.execute(
            """INSERT INTO scan_events
               (scan_id, ts, stage, status, target, severity, kind, evidence, done)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                scan_id, now(), str(stage), str(status), str(target),
                str(severity), str(kind), str(evidence), int(bool(done)),
            ),
        )

    def list_scan_events(self, scan_id: str, limit: int = 500) -> list[dict[str, Any]]:
        rows = self.query(
            "SELECT * FROM scan_events WHERE scan_id=? ORDER BY id DESC LIMIT ?",
            (scan_id, limit),
        )
        return list(reversed(rows))

    # ---------- findings ----------
    def add_findings(
        self,
        findings: list[dict[str, Any]],
        scan_id: str | None = None,
        device_id: str | None = None,
        engagement_id: str | None = None,
    ) -> int:
        ts = now()
        rows = []
        for f in findings:
            rows.append(
                (
                    scan_id,
                    engagement_id or f.get("engagement_id"),
                    device_id or f.get("device_id"),
                    ts,
                    str(f.get("severity", "info")),
                    str(f.get("kind", "unknown")),
                    str(f.get("target", "")),
                    str(f.get("evidence", "")),
                    json.dumps(f.get("raw", {})),
                )
            )
        if not rows:
            return 0
        with self._conn() as conn:
            # Results may arrive from an agent with a scan_id the backend never
            # created (the scanner worker does create one). Keep the FK honest.
            for sid in {row[0] for row in rows if row[0]}:
                conn.execute(
                    """INSERT OR IGNORE INTO scans
                       (scan_id, engagement_id, started, status, detail)
                       VALUES (?, ?, ?, 'external', 'from androidplug')""",
                    (sid, rows[0][1], now()),
                )
            conn.executemany(
                """INSERT INTO findings
                   (scan_id, engagement_id, device_id, time, severity, kind,
                    target, evidence, raw)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                rows,
            )
        return len(rows)

    def list_findings(self, limit: int = 1000, engagement_id: str | None = None) -> list[dict[str, Any]]:
        if engagement_id:
            rows = self.query(
                """SELECT * FROM findings WHERE engagement_id=?
                   ORDER BY time DESC, id DESC LIMIT ?""",
                (engagement_id, limit),
            )
        else:
            rows = self.query(
                "SELECT * FROM findings ORDER BY time DESC, id DESC LIMIT ?", (limit,)
            )
        for row in rows:
            try:
                row["raw"] = json.loads(row["raw"])
            except (ValueError, TypeError):
                pass
        return rows

    # ---------- verification / triage inputs ----------
    def list_events_for_engagement(self, engagement_id: str) -> list[dict[str, Any]]:
        return self.query(
            """SELECT e.* FROM scan_events e
               JOIN scans s ON e.scan_id = s.scan_id
               WHERE s.engagement_id=? ORDER BY e.id""",
            (engagement_id,),
        )

    def add_verification(
        self,
        finding_id: int,
        verdict: str,
        confidence: float,
        method: str = "rules",
        scan_id: str | None = None,
        engagement_id: str | None = None,
        checks: list[Any] | None = None,
        evidence_refs: list[Any] | None = None,
        duplicate_of: int | None = None,
        reason: str = "",
    ) -> int:
        return self.execute(
            """INSERT INTO verifications
               (finding_id, scan_id, engagement_id, verdict, confidence, method,
                checks, evidence_refs, duplicate_of, reason, created)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                finding_id, scan_id, engagement_id, verdict, float(confidence), method,
                json.dumps(checks or []), json.dumps(evidence_refs or []),
                duplicate_of, reason, now(),
            ),
        )

    def latest_verification(self, finding_id: int) -> dict[str, Any] | None:
        rows = self.query(
            "SELECT * FROM verifications WHERE finding_id=? ORDER BY id DESC LIMIT 1",
            (finding_id,),
        )
        if not rows:
            return None
        row = rows[0]
        for key in ("checks", "evidence_refs"):
            try:
                row[key] = json.loads(row[key])
            except (ValueError, TypeError):
                row[key] = []
        return row

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM findings WHERE id=?", (finding_id,))
        if not rows:
            return None
        row = rows[0]
        try:
            row["raw"] = json.loads(row["raw"])
        except (ValueError, TypeError):
            pass
        return row

    def get_scan_event(self, event_id: int) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM scan_events WHERE id=?", (event_id,))
        return rows[0] if rows else None

    def list_recommendations(
        self, engagement_id: str | None = None, finding_id: int | None = None
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id is not None:
            clauses.append("engagement_id=?")
            params.append(engagement_id)
        if finding_id is not None:
            clauses.append("finding_id=?")
            params.append(finding_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = self.query(
            f"SELECT * FROM recommendations{where} ORDER BY priority DESC, id",
            tuple(params),
        )
        for row in rows:
            try:
                row["steps"] = json.loads(row["steps"])
            except (ValueError, TypeError):
                row["steps"] = []
        return rows

    def add_recommendation(self, proposal: dict[str, Any]) -> int:
        ts = now()
        return self.execute(
            """INSERT INTO recommendations
               (finding_id, engagement_id, lane, title, rationale, steps,
                effort, owner, status, priority, recheck_tool, created, updated)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                int(proposal["finding_id"]),
                proposal.get("engagement_id"),
                str(proposal.get("lane", "hardening")),
                str(proposal.get("title", "")),
                str(proposal.get("rationale", "")),
                json.dumps(proposal.get("steps") or []),
                str(proposal.get("effort", "low")),
                str(proposal.get("owner", "phone")),
                str(proposal.get("status", "proposed")),
                float(proposal.get("priority", 0)),
                proposal.get("recheck_tool"),
                ts,
                ts,
            ),
        )

    def get_recommendation(self, recommendation_id: int) -> dict[str, Any] | None:
        rows = self.query(
            "SELECT * FROM recommendations WHERE id=?", (recommendation_id,)
        )
        if not rows:
            return None
        row = rows[0]
        try:
            row["steps"] = json.loads(row["steps"])
        except (ValueError, TypeError):
            row["steps"] = []
        return row

    def update_recommendation(
        self, recommendation_id: int, **fields: Any
    ) -> dict[str, Any] | None:
        allowed = {
            "status", "priority", "recheck_scan_id", "recheck_evidence", "closed_at"
        }
        sets: list[str] = []
        params: list[Any] = []
        for key, value in fields.items():
            if key not in allowed:
                raise ValueError(f"cannot update recommendation field {key!r}")
            sets.append(f"{key}=?")
            params.append(value)
        if sets:
            sets.append("updated=?")
            params.append(now())
            params.append(recommendation_id)
            self.execute(
                f"UPDATE recommendations SET {', '.join(sets)} WHERE id=?",
                tuple(params),
            )
        return self.get_recommendation(recommendation_id)

    # ---------- topology graph ----------
    def clear_graph(self, engagement_id: str) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM graph_edges WHERE engagement_id=?", (engagement_id,))
            conn.execute("DELETE FROM graph_nodes WHERE engagement_id=?", (engagement_id,))

    def upsert_graph_node(
        self,
        node_id: str,
        engagement_id: str,
        kind: str,
        label: str,
        address: str | None = None,
        meta: dict[str, Any] | None = None,
        tvs: float = 0,
        verdict: str | None = None,
        x: float = 0.5,
        y: float = 0.5,
        first_seen: str | None = None,
        last_seen: str | None = None,
    ) -> None:
        ts = first_seen or now()
        last = last_seen or ts
        with self._conn() as conn:
            row = conn.execute(
                "SELECT first_seen FROM graph_nodes WHERE id=?", (node_id,)
            ).fetchone()
            first = row["first_seen"] if row else ts
            conn.execute(
                """INSERT INTO graph_nodes
                   (id, engagement_id, kind, label, address, meta, tvs, verdict,
                    x, y, first_seen, last_seen)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET
                     engagement_id=excluded.engagement_id,
                     kind=excluded.kind, label=excluded.label,
                     address=excluded.address, meta=excluded.meta,
                     tvs=excluded.tvs, verdict=excluded.verdict,
                     x=excluded.x, y=excluded.y, last_seen=excluded.last_seen""",
                (
                    node_id, engagement_id, kind, label, address, json.dumps(meta or {}),
                    float(tvs), verdict, float(x), float(y), first, last,
                ),
            )

    def upsert_graph_edge(
        self,
        engagement_id: str,
        src: str,
        dst: str,
        kind: str,
        evidence_ref: str = "",
        weight: float = 1,
        first_seen: str | None = None,
        last_seen: str | None = None,
    ) -> None:
        ts = first_seen or now()
        last = last_seen or ts
        with self._conn() as conn:
            conn.execute(
                """INSERT OR IGNORE INTO graph_edges
                   (engagement_id, src, dst, kind, evidence_ref, weight, first_seen, last_seen)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (engagement_id, src, dst, kind, evidence_ref, float(weight), ts, last),
            )
            conn.execute(
                """UPDATE graph_edges SET weight=?, last_seen=?
                   WHERE engagement_id=? AND src=? AND dst=? AND kind=? AND evidence_ref=?""",
                (float(weight), last, engagement_id, src, dst, kind, evidence_ref),
            )

    def list_graph_nodes(self, engagement_id: str, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.query(
            """SELECT * FROM graph_nodes WHERE engagement_id=?
               ORDER BY tvs DESC, kind, label LIMIT ?""",
            (engagement_id, limit),
        )
        for row in rows:
            try:
                row["meta"] = json.loads(row["meta"])
            except (ValueError, TypeError):
                row["meta"] = {}
        return rows

    def list_graph_edges(self, engagement_id: str) -> list[dict[str, Any]]:
        return self.query(
            """SELECT * FROM graph_edges WHERE engagement_id=?
               ORDER BY weight DESC, id""",
            (engagement_id,),
        )

    def get_graph_node(self, node_id: str) -> dict[str, Any] | None:
        rows = self.query("SELECT * FROM graph_nodes WHERE id=?", (node_id,))
        if not rows:
            return None
        row = rows[0]
        try:
            row["meta"] = json.loads(row["meta"])
        except (ValueError, TypeError):
            row["meta"] = {}
        return row
