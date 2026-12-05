"""Offline ingest: replay captured frames from disk. No radio is opened.

Accepted record shape (JSONL, one object per line):
    {"ts": 1763000000.0, "transport": "ble_adv", "address": "c4:..",
     "rssi": -61, "hex": "<full advertising payload hex>"}
    {"ts": 1763000000.0, "transport": "odid_pack", "hex": "<odid message pack hex>"}
    {"ts": 1763000000.0, "transport": "odid_msg", "hex": "<single 25-byte message hex>"}
    {"ts": 1763000000.0, "transport": "hci_mon", "hex": "<HCI monitor record>"}
    {"ts": 1763000000.0, "transport": "wifi", "hex": "<radiotap + 802.11 frame>"}

`transport: odid_pack` / `odid_msg` is the shape a Wi-Fi extractor emits after
it has pulled the vendor element body, and the shape the simulator emits.
`hci_mon` and `wifi` are raw frames, replayed through the same parsers the
live adapters use.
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
    freq_mhz: int | None = None
    channel: int | None = None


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
            ts = rec.get("ts", 0.0)
            if transport == "ble_adv":
                adv = parse_advertising_frame(rec.get("address", "??"), blob,
                                              rec.get("rssi"))
                if adv is None:
                    continue
                yield Frame(ts, transport, decode_pack(adv.payload),
                            adv.address, adv.rssi_dbm)
            elif transport in ("hci_mon", "hci"):
                yield from _hci_frames(blob, ts)
            elif transport in ("wifi", "wifi_radiotap"):
                frame = _wifi_frame(blob, ts)
                if frame is not None:
                    yield frame
            else:
                yield Frame(ts, transport, decode_pack(blob),
                            rec.get("address"), rec.get("rssi"))


def _hci_frames(blob: bytes, ts: float) -> Iterator[Frame]:
    from .hci import advertising_from_event, iter_monitor_records
    for opcode, _index, payload in iter_monitor_records(blob):
        for adv in advertising_from_event(opcode, payload):
            try:
                messages = decode_pack(adv.payload)
            except ValueError:
                continue
            if not messages:
                continue
            yield Frame(ts, "ble_adv", messages, adv.address, adv.rssi_dbm)


def _wifi_frame(blob: bytes, ts: float) -> Frame | None:
    from .wifi import parse_wifi_frame
    parsed = parse_wifi_frame(blob)
    if parsed is None or not parsed.messages:
        return None
    return Frame(ts, "wifi", parsed.messages, parsed.address, parsed.rssi,
                 freq_mhz=parsed.freq_mhz, channel=parsed.channel)
