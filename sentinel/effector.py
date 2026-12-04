"""Effector interface — cue only.

This project contains NO transmit, jamming, spoofing, or command-injection code,
and no adapter here can be enabled to produce RF. `cue()` hands a validated track
to whatever the customer's authorized system consumes: a display, a case
management queue, a sUAS mitigation system operated by trained personnel.

The interface is deliberately narrow because the lawful sequence for any
mitigation is (A) detect/identify/track -> (B) warn the operator -> (C)/(D)
disrupt or seize control (6 U.S.C. 124n(b)(1)), and steps (B)-(D) belong to an
agency with the statutory authority and the (d)(2) training -- not to a detector.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any


class AuthorizationRequired(RuntimeError):
    """Raised when a cue is attempted without a recorded authority basis."""


@dataclass
class Authorization:
    """Everything a real mitigation action must be able to point at afterwards."""
    authority_basis: str          # e.g. "6 U.S.C. 124n(a)(2) + agency SOP 4.2"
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
            headers={"Content-Type": "application/json", "User-Agent": "sentinel/1.0"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return {"sink": self.name, "status": resp.status}


def build(spec: str) -> NullEffector | JsonlEffector | WebhookEffector:
    if spec in ("", "null"):
        return NullEffector()
    if spec.startswith("jsonl:"):
        return JsonlEffector(spec.split(":", 1)[1])
    if spec.startswith("http"):
        return WebhookEffector(spec)
    raise ValueError(f"unknown effector spec: {spec}")
