"""scannerplug: gRPC scan worker, Textual TUI and SQLite finding writer."""

__all__ = ["register", "serve"]


def serve(address: str | None = None):
    """Lazy import so importing the plugin doesn't start a gRPC stack."""
    from .worker import serve as _serve

    return _serve(address)


def register(app, db) -> None:
    """Expose scanner metadata on the FastAPI app (the worker is a separate process)."""
    from fastapi import APIRouter, Depends

    from core.auth import require_token

    router = APIRouter(
        prefix="/scanner", tags=["scannerplug"], dependencies=[Depends(require_token)]
    )

    @router.get("/status")
    def status() -> dict[str, object]:
        return {
            "ok": True,
            "transport": "grpc",
            "service": "redteam.scanner.Scanner/StreamScan",
            "clearlist_enforced": True,
        }

    app.include_router(router)
