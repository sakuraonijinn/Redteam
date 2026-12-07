"""Plugin loader: every plugin exposes register(app, db)."""

from __future__ import annotations

import importlib
from typing import Any

PLUGIN_MODULES = (
    "plugins.androidplug",
    "plugins.engagementplug",
    "plugins.scannerplug",
)


def load_plugins(app: Any, db: Any) -> list[str]:
    loaded: list[str] = []
    for name in PLUGIN_MODULES:
        module = importlib.import_module(name)
        register = getattr(module, "register", None)
        if not callable(register):
            raise RuntimeError(f"plugin {name} has no register(app, db)")
        register(app, db)
        loaded.append(name)
    return loaded
