"""Local token auth for the lab backend and gRPC worker.

The token is never stored in config.json. It comes from REDTEAM_LAB_TOKEN,
or from data/token (created on first use with 0600 permissions).
"""

from __future__ import annotations

import hmac
import os
import secrets
from pathlib import Path

from fastapi import Header, HTTPException

from core.config import ROOT

TOKEN_PATH = ROOT / "data" / ".token"
ENV_TOKEN = "REDTEAM_LAB_TOKEN"


def token() -> str:
    """Return the lab token, creating a local one on first use."""
    env = os.environ.get(ENV_TOKEN)
    if env:
        return env
    if TOKEN_PATH.exists():
        return TOKEN_PATH.read_text(encoding="utf-8").strip()
    TOKEN_PATH.parent.mkdir(parents=True, exist_ok=True)
    value = secrets.token_urlsafe(32)
    fd = os.open(TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(value + "\n")
    return value


def check_token(presented: str | None) -> bool:
    if not presented:
        return False
    candidate = presented.strip()
    if candidate.lower().startswith("bearer "):
        candidate = candidate[7:].strip()
    return hmac.compare_digest(candidate, token())


def require_token(authorization: str | None = Header(default=None)) -> None:
    """FastAPI dependency; attach to every endpoint that touches lab data."""
    if not check_token(authorization):
        raise HTTPException(status_code=401, detail="valid bearer token required")


def grpc_metadata_token(metadata: object) -> str | None:
    """Pull the authorization value from gRPC invocation metadata."""
    try:
        for key, value in metadata:  # type: ignore[union-attr]
            if str(key).lower() in ("authorization", "token"):
                return str(value)
    except (TypeError, ValueError):
        pass
    return None
