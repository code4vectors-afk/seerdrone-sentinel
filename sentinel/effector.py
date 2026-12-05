"""Effector interface — cue only.

SeerDrone is passive airspace awareness. ``cue()`` hands a graded track to
a person: a display, a JSONL file, an HTTP endpoint, or a phone via ntfy.
Nothing in this module transmits radio, and no effector can be pointed at
a radio. A cue is advisory. The authorization record is required so every
notification can be tied back to who allowed it and for how long.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any

from . import __version__


class AuthorizationRequired(RuntimeError):
    """Raised when a cue is attempted without a recorded authority basis."""


@dataclass
class Authorization:
    """Everything a real mitigation action must be able to point at afterwards."""
    authority_basis: str          # recorded reason this cue is allowed
    agency: str
    operator_id: str              # trained person on console
    range_control_officer: str    # for test ranges
    host_nation_clearance: str    # for any non-US test location
    valid_from: float
    valid_to: float

    def check(self) -> None:
        missing = [f for f in ("authority_basis", "agency", "operator_id")
                   if not getattr(self, f)]
        if missing:
            raise AuthorizationRequired(f"missing authorization fields: {missing}")
        now = time.time()
        if not (self.valid_from <= now <= self.valid_to):
            raise AuthorizationRequired("authorization window not in effect")

    @classmethod
    def from_env(cls) -> "Authorization":
        return cls(
            authority_basis=os.environ.get("SENTINEL_AUTHORITY", ""),
            agency=os.environ.get("SENTINEL_AGENCY", ""),
            operator_id=os.environ.get("SENTINEL_OPERATOR", ""),
            range_control_officer=os.environ.get("SENTINEL_RCO", ""),
            host_nation_clearance=os.environ.get("SENTINEL_HOST_CLEARANCE", ""),
            valid_from=float(os.environ.get("SENTINEL_VALID_FROM", 0)),
            valid_to=float(os.environ.get("SENTINEL_VALID_TO", 0)),
        )


@dataclass
class Cue:
    track_id: str
    uas_id: str
    threat_score: int
    reasons: list[str]
    position: dict[str, float]
    range_nm: float
    bearing_deg: float
    kind: str = ""
    emitted_at: float = field(default_factory=time.time)

    def to_json(self) -> str:
        return json.dumps({"type": "cue", **self.__dict__}, default=str)


def _require(auth: Authorization | None) -> None:
    if auth is None:
        raise AuthorizationRequired(
            "no Authorization supplied: every cue must carry an authority basis")
    auth.check()


class NullEffector:
    """Default sink: records the cue and does nothing else. No radio is touched."""

    name = "null"

    def __init__(self) -> None:
        self.log: list[Cue] = []

    def cue(self, cue: Cue, auth: Authorization | None = None) -> dict[str, Any]:
        _require(auth)   # a recorded authority basis is required even to *queue*
        self.log.append(cue)
        return {"sink": self.name, "accepted": True, "cue": cue.track_id,
                "note": "queued for human review; this project transmits nothing"}


class JsonlEffector:
    """Appends cues to a JSONL file for downstream systems (SIEM, CAD, video wall)."""
    name = "jsonl"

    def __init__(self, path: str) -> None:
        self.path = path

    def cue(self, cue: Cue, auth: Authorization | None = None) -> dict[str, Any]:
        _require(auth)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(cue.to_json() + "\n")
        return {"sink": self.name, "accepted": True, "path": self.path}


class WebhookEffector:
    """POSTs the cue to an operator-facing endpoint (dashboard, ticket queue)."""
    name = "webhook"

    def __init__(self, url: str, timeout: float = 3.0) -> None:
        if not url.startswith(("http://", "https://")):
            raise ValueError("webhook URL must be http(s)")
        self.url = url
        self.timeout = timeout

    def cue(self, cue: Cue, auth: Authorization | None = None) -> dict[str, Any]:
        import urllib.request
        _require(auth)
        req = urllib.request.Request(
            self.url, data=cue.to_json().encode(), method="POST",
            headers={"Content-Type": "application/json",
                     "User-Agent": f"sentinel/{__version__}"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return {"sink": self.name, "status": resp.status}


class NtfyEffector:
    """POST a short alert to an ntfy topic.

    The topic and server come from the ``ntfy:TOPIC`` spec, the environment,
    or a config object, in that order for the topic. The server falls back
    to ``https://ntfy.sh`` only after the environment and the config. A
    bearer token is read from ``SENTINEL_NTFY_TOKEN`` and is never written
    into the message body or the return value.

    Grading, the allowlist, and the dedupe window all run before ``cue``
    is called. This class does not decide that a track is worth a phone
    notification; it only delivers the ones the tracker already emitted.
    """

    name = "ntfy"

    def __init__(self, topic: str, server: str = "https://ntfy.sh",
                 token: str | None = None, timeout: float = 5.0) -> None:
        self.topic = _check_topic(topic)
        self.server = _check_server(server)
        self.token = token or None
        self.timeout = timeout
        self.url = self.server.rstrip("/") + "/" + self.topic

    def cue(self, cue: Cue, auth: Authorization | None = None, opener=None) -> dict[str, Any]:
        import urllib.request
        _require(auth)
        body = _ntfy_body(cue).encode("utf-8")
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Title": _header_text(
                f"{cue.kind or 'ALERT'} {cue.uas_id} score {cue.threat_score}"),
            "Priority": _ntfy_priority(cue.threat_score),
            "Tags": "rotating_light" if cue.threat_score >= 80 else "warning",
            "User-Agent": f"sentinel/{__version__}",
        }
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(self.url, data=body, method="POST", headers=headers)
        open_url = opener or urllib.request.urlopen
        with open_url(req, timeout=self.timeout) as resp:
            return {"sink": self.name, "status": getattr(resp, "status", None),
                    "topic": self.topic}


def _check_topic(topic: str) -> str:
    if not topic or len(topic) > 128:
        raise ValueError("ntfy topic is required (SENTINEL_NTFY_TOPIC or ntfy:TOPIC)")
    if any(ch in topic for ch in " /\r\n\t\\#?"):
        raise ValueError("ntfy topic must be a single path segment")
    return topic


def _check_server(server: str) -> str:
    if not server.startswith(("http://", "https://")):
        raise ValueError("ntfy server must be http(s)")
    if any(ch in server for ch in "\r\n\t "):
        raise ValueError("ntfy server contains whitespace")
    return server.rstrip("/")


def _header_text(value: str, limit: int = 180) -> str:
    cleaned = "".join(ch for ch in value if 32 <= ord(ch) < 127)
    return (cleaned[:limit] or "alert")


def _ntfy_priority(score: int) -> str:
    if score >= 80:
        return "5"
    if score >= 50:
        return "4"
    return "3"


def _ntfy_body(cue: Cue) -> str:
    pos = cue.position or {}
    label = cue.kind or "ALERT"
    lines = [
        f"{label} score {cue.threat_score}",
        f"UAS {cue.uas_id}",
        f"range {cue.range_nm} NM  bearing {cue.bearing_deg}",
        "; ".join(cue.reasons),
    ]
    lat = pos.get("latitude")
    lon = pos.get("longitude")
    if isinstance(lat, float) and isinstance(lon, float):
        lines.append(f"position {lat:.5f}, {lon:.5f}")
    return "\n".join(lines)


def ntfy_from_settings(spec: str, config: dict | None = None) -> NtfyEffector:
    """Build an ntfy effector. Topic: spec, then env, then config.

    A token key in ``config`` is refused. The token is environment-only.
    """
    raw = {}
    if config:
        raw = config.get("ntfy") or {}
        if not isinstance(raw, dict):
            raise ValueError("ntfy config must be an object")
        secret = [key for key in ("token", "password", "bearer", "secret") if key in raw]
        if secret:
            raise ValueError(
                "ntfy credentials belong in the environment, not the config "
                f"({', '.join(secret)})")
    explicit = spec.split(":", 1)[1] if spec.startswith("ntfy:") else ""
    topic = explicit or os.environ.get("SENTINEL_NTFY_TOPIC") or raw.get("topic") or ""
    server = os.environ.get("SENTINEL_NTFY_SERVER") or raw.get("server") or "https://ntfy.sh"
    token = os.environ.get("SENTINEL_NTFY_TOKEN") or None
    if token == "":
        token = None
    return NtfyEffector(str(topic), str(server), token)


def build(spec: str, config: dict | None = None) -> NullEffector | JsonlEffector | WebhookEffector | NtfyEffector:
    if spec in ("", "null"):
        return NullEffector()
    if spec.startswith("jsonl:"):
        return JsonlEffector(spec.split(":", 1)[1])
    if spec == "ntfy" or spec.startswith("ntfy:"):
        return ntfy_from_settings(spec, config)
    if spec.startswith("http"):
        return WebhookEffector(spec)
    raise ValueError(f"unknown effector spec: {spec}")
