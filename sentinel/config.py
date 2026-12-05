"""Optional JSON config for a sensor node.

Credentials do not belong in this file. ``load_config`` rejects an ntfy
token, password, or bearer so a world-readable config on the Pi cannot
become the place the secret lives. Put those in the environment.
"""
from __future__ import annotations

import json

_SECRET_KEYS = ("token", "password", "bearer", "secret")


def load_config(path: str | None) -> dict:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("config must be a JSON object")
    ntfy = data.get("ntfy")
    if ntfy is not None:
        if not isinstance(ntfy, dict):
            raise ValueError("ntfy config must be an object")
        present = [key for key in _SECRET_KEYS if key in ntfy]
        if present:
            raise ValueError(
                "ntfy credentials belong in the environment, not the config file "
                f"({', '.join(present)})")
    return data
