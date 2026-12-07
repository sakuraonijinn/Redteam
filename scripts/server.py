"""Foreground uvicorn entry point. Run another terminal for the scanner worker."""

from __future__ import annotations

import os

import uvicorn

from core.app import app

if __name__ == "__main__":
    uvicorn.run(
        app,
        host=os.environ.get("REDTEAM_LAB_HOST", "127.0.0.1"),
        port=int(os.environ.get("REDTEAM_LAB_PORT", "7080")),
        log_level="info",
    )
