"""Offline ingest: replay captured frames from disk. No radio is opened.

Accepted record shape (JSONL, one object per line):
    {"ts": 1763000000.0, "transport": "ble_adv", "address": "c4:..",
     "rssi": -61, "hex": "<full advertising payload hex>"}
    {"ts": 1763000000.0, "transport": "odid_pack", "hex": "<odid message pack hex>"}
    {"ts": 1763000000.0, "transport": "odid_msg", "hex": "<single 25-byte message hex>"}

`transport: odid_pack` / `odid_msg` is the shape a Wi-Fi NAN/Beacon extractor
emits after it has pulled the vendor element body, and the shape the simulator
emits -- so one replay path serves captures and bench tests.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Iterator

from ..f3411 import decode_pack, RawMessage
from .ble import parse_advertising_frame


@dataclass
class Frame:
    ts: float
    transport: str
    messages: list[RawMessage]
    address: str | None = None
    rssi: int | None = None


def iter_frames(path: str) -> Iterator[Frame]:
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: bad JSON ({exc})") from exc
            blob = bytes.fromhex(rec["hex"])
            transport = rec.get("transport", "odid_pack")
            if transport == "ble_adv":
                adv = parse_advertising_frame(rec.get("address", "??"), blob,
                                              rec.get("rssi"))
                if adv is None:
                    continue
                yield Frame(rec.get("ts", 0.0), transport, decode_pack(adv.payload),
                            adv.address, adv.rssi_dbm)
            else:
                yield Frame(rec.get("ts", 0.0), transport, decode_pack(blob),
                            rec.get("address"), rec.get("rssi"))
