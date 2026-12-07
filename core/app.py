"""FastAPI application factory for the lab backend."""

from __future__ import annotations

from fastapi import Depends, FastAPI, Response

from core.auth import require_token
from core.config import load_config
from core.db import Database
from core.export import export_csv, export_json
from core.plugins import load_plugins
from core.tasks import TaskManager
from core.topology import TopologyBuilder


def create_app(db: Database | None = None, config: dict | None = None) -> FastAPI:
    config = config or load_config()
    db = db or Database(config["db_path"])
    app = FastAPI(title="redteam-lab", version="0.2.0")
    app.state.db = db
    app.state.config = config
    app.state.tasks = TaskManager(db, config)
    app.state.topology = TopologyBuilder(db, config)
    app.state.plugins = load_plugins(app, db)

    @app.get("/health")
    def health() -> dict[str, object]:
        return {"ok": True, "plugins": app.state.plugins}

    @app.get("/export/json", dependencies=[Depends(require_token)])
    def export_json_route(
        limit: int = 1000, engagement_id: str | None = None
    ) -> Response:
        return Response(
            content=export_json(db, limit, engagement_id), media_type="application/json"
        )

    @app.get("/export/csv", dependencies=[Depends(require_token)])
    def export_csv_route(
        limit: int = 1000, engagement_id: str | None = None
    ) -> Response:
        return Response(
            content=export_csv(db, limit, engagement_id), media_type="text/csv"
        )

    return app


app = create_app()
