"""Track fusion and threat grading.

Consumes decoded F3411 messages, maintains one track per UAS ID, and produces
graded alerts. Deliberately conservative: it reports and ranks, it does not act.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from typing import Any, Iterable

from .f3411 import RawMessage
from .geo import haversine_nm, haversine_miles, bearing_deg, feet

STALE_AFTER_S = 10.0
SPOOF_WINDOW_S = 5.0
SPOOF_DISTANCE_NM = 2.0
IMPLAUSIBLE_SPEED_MPS = 100.0
FAA_CEILING_FT = 400.0


@dataclass
class Fence:
    name: str
    latitude: float
    longitude: float
    radius_nm: float

    def contains(self, lat: float, lon: float) -> bool:
        return haversine_nm(self.latitude, self.longitude, lat, lon) <= self.radius_nm


@dataclass
class Fix:
    latitude: float
    longitude: float
    altitude_m: float | None
    height_agl_ft: float | None
    speed_mps: float | None
    status: str
    at: float


@dataclass
class Track:
    uas_id: str
    id_type: str = "UNKNOWN"
    ua_type: str = "UNKNOWN"
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    fixes: list[Fix] = field(default_factory=list)
    operator: dict[str, float] | None = None
    operator_source: str | None = None
    operator_id: str | None = None
    description: str | None = None
    packets: int = 0
    messages: dict[str, int] = field(default_factory=dict)

    # derived
    def last(self) -> Fix | None:
        return self.fixes[-1] if self.fixes else None

    def spoof_suspect(self) -> str | None:
        recent = [f for f in self.fixes if self.last_seen - f.at <= SPOOF_WINDOW_S]
        for a in recent:
            for b in recent:
                if a is b:
                    continue
                d = haversine_nm(a.latitude, a.longitude, b.latitude, b.longitude)
                dt = abs(a.at - b.at)
                implied = (d * 1852.0) / dt if dt > 0 else float("inf")
                if d > SPOOF_DISTANCE_NM:
                    return (f"same UAS ID reported {d:.1f} NM apart within "
                            f"{SPOOF_WINDOW_S:.0f}s")
                if implied > IMPLAUSIBLE_SPEED_MPS:
                    return f"implied speed {implied:.0f} m/s exceeds physical limit"
        return None


@dataclass
class Alert:
    track_id: str
    uas_id: str
    kind: str
    threat_score: int
    reasons: list[str]
    position: dict[str, Any]
    range_nm: float | None
    bearing_deg: float | None
    at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


class Tracker:
    """Grades tracks against one or more fences.

    `allowlist` holds UAS IDs that are authorised to be there (your own patrol
    aircraft, the customer's Part 107 fleet). An allowlisted track with a live
    operator position is logged, not alerted -- a console that screams at its own
    aircraft is a console operators learn to ignore.
    """

    def __init__(self, fences: Iterable[Fence],
                 allowlist: Iterable[str] | None = None) -> None:
        self.fences = list(fences)
        self.allowlist = {a.strip().upper() for a in (allowlist or ()) if a.strip()}
        self.tracks: dict[str, Track] = {}
        self._alerted: dict[str, tuple[str, float]] = {}

    def is_authorized(self, track: Track) -> bool:
        return track.uas_id.strip().upper() in self.allowlist

    # ------------------------------------------------------------------ #
    def ingest(self, messages: Iterable[RawMessage], now: float | None = None) -> list[Track]:
        now = now if now is not None else time.time()
        touched: list[Track] = []
        for m in messages:
            t = self._apply(m, now)
            if t is not None:
                touched.append(t)
        return touched

    def _apply(self, m: RawMessage, now: float) -> Track | None:
        d = m.data
        if m.kind == "BASIC_ID":
            t = self._get(d["uas_id"], now)
            t.id_type, t.ua_type = d["id_type"], d["ua_type"]
            t.messages["BASIC_ID"] = t.messages.get("BASIC_ID", 0) + 1
            return t
        if m.kind == "LOCATION":
            lat, lon = d["latitude"], d["longitude"]
            if lat == 0.0 and lon == 0.0:
                return None                      # sentinel for "no position"
            t = self._get_by_recent(now)
            if t is None:
                return None                      # location without a Basic ID yet
            alt = d["alt_geo_m"] if d["alt_geo_m"] != -1000.0 else d["alt_baro_m"]
            h = d["height_m"]
            t.fixes.append(Fix(
                latitude=lat, longitude=lon,
                altitude_m=None if alt == -1000.0 else alt,
                height_agl_ft=None if h == -1000.0 else feet(h),
                speed_mps=d["speed_h_mps"], status=d["status"], at=now))
            t.last_seen = now
            t.messages["LOCATION"] = t.messages.get("LOCATION", 0) + 1
            return t
        if m.kind == "SYSTEM":
            t = self._get_by_recent(now)
            if t is None:
                return None
            la, lo = d["operator_latitude"], d["operator_longitude"]
            if la or lo:
                t.operator = {"latitude": la, "longitude": lo}
                t.operator_source = d["operator_location_type"]
            t.messages["SYSTEM"] = t.messages.get("SYSTEM", 0) + 1
            return t
        if m.kind == "OPERATOR_ID":
            t = self._get_by_recent(now)
            if t is None:
                return None
            t.operator_id = d["operator_id"] or t.operator_id
            t.messages["OPERATOR_ID"] = t.messages.get("OPERATOR_ID", 0) + 1
            return t
        if m.kind == "SELF_ID":
            t = self._get_by_recent(now)
            if t is None:
                return None
            t.description = d["description"] or t.description
            t.messages["SELF_ID"] = t.messages.get("SELF_ID", 0) + 1
            return t
        return None

    def _get(self, uas_id: str, now: float) -> Track:
        t = self.tracks.get(uas_id)
        if t is None:
            t = Track(uas_id=uas_id, first_seen=now, last_seen=now)
            self.tracks[uas_id] = t
        t.last_seen = now
        t.packets += 1
        return t

    def _get_by_recent(self, now: float) -> Track | None:
        """Bind a non-ID message to the most recently updated track (packs are ordered)."""
        fresh = [t for t in self.tracks.values() if now - t.last_seen <= 2.0]
        if not fresh:
            return None
        return max(fresh, key=lambda t: t.last_seen)

    # ------------------------------------------------------------------ #
    def grade(self, track: Track) -> Alert | None:
        fix = track.last()
        if fix is None:
            return None
        reasons: list[str] = []
        score = 0
        inside = False
        nearest: Fence | None = None
        nearest_nm: float | None = None
        for fence in self.fences:
            r = haversine_nm(fence.latitude, fence.longitude, fix.latitude, fix.longitude)
            if nearest_nm is None or r < nearest_nm:
                nearest, nearest_nm = fence, r
            if r <= fence.radius_nm:
                score += 40
                inside = True
                reasons.append(f"inside defended area '{fence.name}' ({r:.2f} NM)")
                break
        if fix.status == "AIRBORNE":
            score += 10
            reasons.append("airborne")
        elif fix.status in ("EMERGENCY", "REMOTE_ID_SYSTEM_FAILURE"):
            score += 20
            reasons.append(f"status {fix.status}")
        if fix.height_agl_ft is not None and fix.height_agl_ft > FAA_CEILING_FT:
            score += 15
            reasons.append(f"height {fix.height_agl_ft:.0f} ft AGL above 400 ft")
        if track.operator is None:
            score += 10
            reasons.append("no operator position broadcast")
        spoof = track.spoof_suspect()
        if spoof:
            score += 25
            reasons.append(f"spoof indicator: {spoof}")
        if track.id_type == "NONE":
            score += 10
            reasons.append("no Basic ID type declared")

        if self.is_authorized(track) and track.operator is not None:
            return None                       # known aircraft, full data: log only

        score = min(score, 100)
        if score < 25:
            return None
        if inside:
            kind = "INTRUSION"
        elif nearest_nm is not None and nearest is not None and nearest_nm <= 2 * nearest.radius_nm:
            kind = "APPROACH"
        else:
            kind = "OBSERVATION"
        return Alert(
            track_id=track.uas_id, uas_id=track.uas_id,
            kind=kind,
            threat_score=score, reasons=reasons,
            position={"latitude": fix.latitude, "longitude": fix.longitude,
                      "altitude_m": fix.altitude_m, "height_agl_ft": fix.height_agl_ft},
            range_nm=round(nearest_nm, 3) if nearest_nm is not None else None,
            bearing_deg=round(bearing_deg(nearest.latitude, nearest.longitude,
                                          fix.latitude, fix.longitude), 1)
            if nearest else None)

    def sweep(self, now: float | None = None) -> list[Alert]:
        now = now if now is not None else time.time()
        alerts: list[Alert] = []
        for t in self.tracks.values():
            if now - t.last_seen > STALE_AFTER_S:
                continue
            a = self.grade(t)
            if a is None:
                continue
            prev = self._alerted.get(t.uas_id)
            if prev and prev[0] == a.kind and now - prev[1] < 30.0:
                continue                          # de-dupe: one alert per track per 30 s
            self._alerted[t.uas_id] = (a.kind, now)
            alerts.append(a)
        return sorted(alerts, key=lambda a: -a.threat_score)

    def summary(self) -> list[dict]:
        return [{
            "uas_id": t.uas_id, "ua_type": t.ua_type, "id_type": t.id_type,
            "packets": t.packets, "fixes": len(t.fixes),
            "last_fix": asdict(t.last()) if t.last() else None,
            "operator": t.operator, "operator_id": t.operator_id,
            "description": t.description,
        } for t in self.tracks.values()]
