"""Software emitter for bench tests and demos. Emits bytes to a file, never RF.

Three canned scenarios, deterministic under --seed:

  patrol    one authorized UAS transiting the fence edge, full data (operator
            position, operator ID, description) -- the false-alarm control
  intruder  one UAS approaching the defended point, high AGL, no operator
            position broadcast -- the graded intrusion
  spoof     two different positions claiming the same UAS ID inside 5 s -- the
            spoof/anomaly detector

Output records are the same JSONL shape `sources.blobs` replays, so the exact
pipeline that will read real captures is what the demo exercises.
"""
from __future__ import annotations

import json
import math
import random
import time
from dataclasses import dataclass

from ..f3411 import (encode_basic_id, encode_location, encode_operator_id,
                     encode_pack, encode_self_id, encode_system)


@dataclass
class ScenarioConfig:
    name: str
    base_lat: float = 0.0          # placeholder site, not a real deployment
    base_lon: float = 0.0
    seed: int = 7
    steps: int = 40
    step_seconds: float = 0.5


def _jitter(rng: random.Random, scale: float) -> float:
    return rng.uniform(-scale, scale)


def build_frames(cfg: ScenarioConfig) -> list[dict]:
    rng = random.Random(cfg.seed)
    frames: list[dict] = []
    t0 = time.time() - cfg.steps * cfg.step_seconds

    def emit(idx: int, pack: bytes, address: str, rssi: int) -> None:
        frames.append({"ts": t0 + idx * cfg.step_seconds, "transport": "ble_adv",
                       "address": address, "rssi": rssi, "hex": _ble_wrap(pack).hex()})

    # 0.5 s between frames: at 14.5 m/s a step is ~7.25 m ~ 6.5e-5 deg of latitude.
    # Keep the geometry consistent with the broadcast speed, or the anomaly
    # detector correctly flags the simulator as a spoofer (which it did).
    if cfg.name == "patrol":
        for i in range(cfg.steps):
            frac = i / max(1, cfg.steps - 1)
            lat = cfg.base_lat + 0.0100 + frac * 0.00108     # ~120 m at 6 m/s
            lon = cfg.base_lon - 0.0040 + frac * 0.00054
            msgs = [
                encode_basic_id("1596F3D2A1B4C8E0", id_type=1, ua_type=2),
                encode_location(latitude=lat + _jitter(rng, 3e-6),
                                longitude=lon + _jitter(rng, 3e-6),
                                alt_geo_m=45.0, height_m=90.0,
                                speed_h_mps=6.0, speed_v_mps=0.2,
                                status=2, direction_deg=45.0),
                encode_system(operator_latitude=cfg.base_lat + 0.0105,
                              operator_longitude=cfg.base_lon - 0.0038,
                              operator_alt_geo_m=3.0, timestamp_s=i),
                encode_operator_id("EXAMPLE-014", op_id_type=0),
                encode_self_id("authorized patrol sweep", desc_type=0),
            ]
            emit(i, encode_pack(msgs), "c4:11:22:33:44:01", -58)

    elif cfg.name == "intruder":
        # starts 3.05 km (1.65 NM) north of the defended point and closes at
        # 14.5 m/s, crossing the 1.5 NM fence in the final frames
        start_lat = cfg.base_lat + 3050.0 / 111320.0
        step_deg = (14.5 * cfg.step_seconds) / 111320.0
        for i in range(cfg.steps):
            lat = start_lat - i * step_deg + _jitter(rng, 4e-6)
            lon = cfg.base_lon + 0.0008 * (1 - i / max(1, cfg.steps - 1)) + _jitter(rng, 4e-6)
            msgs = [
                encode_basic_id("UNREGISTERED000000001", id_type=0, ua_type=2),
                encode_location(latitude=lat, longitude=lon,
                                alt_geo_m=140.0, height_m=150.0,
                                speed_h_mps=14.5, speed_v_mps=-0.8,
                                status=2, direction_deg=225.0),
                encode_self_id("no operator broadcast", desc_type=0),
            ]
            emit(i, encode_pack(msgs), "c4:11:22:33:44:02", -71)

    elif cfg.name == "spoof":
        for i in range(cfg.steps):
            msgs = [
                encode_basic_id("1596F3D2A1B4C8E0", id_type=1, ua_type=2),
                encode_location(latitude=cfg.base_lat + 0.002,
                                longitude=cfg.base_lon + 0.002,
                                height_m=120.0, status=2),
            ]
            emit(i, encode_pack(msgs), "c4:11:22:33:44:03", -60)
            if i % 2 == 1:
                msgs2 = [
                    encode_basic_id("1596F3D2A1B4C8E0", id_type=1, ua_type=2),
                    encode_location(latitude=cfg.base_lat - 0.120,
                                    longitude=cfg.base_lon - 0.120,
                                    height_m=120.0, status=2),
                ]
                emit(i, encode_pack(msgs2), "c4:11:22:33:44:04", -84)
    else:
        raise ValueError(f"unknown scenario: {cfg.name}")
    return frames


def _ble_wrap(pack: bytes) -> bytes:
    """Wrap an ODID pack in a BLE AD structure the parser will accept."""
    body = bytes([0x0D]) + pack                    # app code + pack
    ad = bytes([0xFA, 0xFF]) + body                # 0xFFFA little-endian
    return bytes([len(ad) + 1, 0x16]) + ad


def write_jsonl(path: str, cfg: ScenarioConfig) -> int:
    frames = build_frames(cfg)
    with open(path, "w", encoding="utf-8") as fh:
        for f in frames:
            fh.write(json.dumps(f) + "\n")
    return len(frames)
