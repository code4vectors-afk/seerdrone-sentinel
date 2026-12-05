"""HCI monitor parser for Bluetooth LE Remote ID advertisements.

The kernel monitor channel (the feed ``btmon`` also uses) delivers HCI
events the controller has already sent to the host. This module turns
those records into the advertising payloads ``ble.extract_remote_id``
already understands. It does not open a socket and it does not write
HCI commands.

Two event shapes are decoded:

* LE Advertising Report (subevent ``0x02``), the legacy 31-byte report.
  One 25-byte ODID message fits. A message pack does not.
* LE Extended Advertising Report (subevent ``0x0D``). This is where a
  full pack arrives. Reports whose data-status bits say the payload is
  incomplete are skipped. This build does not reassemble a payload that
  the controller split across events (the HCI event length byte tops
  out at 255, and a maximum-size pack plus its AD header can exceed the
  data length a single extended report carries).

Limits:

* Nothing is received unless some other program has already enabled LE
  scanning on that controller. Enabling a scan is an HCI command, and
  passive mode does not send one. If the other program is not scanning,
  this feed stays empty on purpose.
* The monitor socket sees what the controller delivered to the host,
  after the controller's own duplicate filter. It is not a copy of the
  air.
* On current mainline kernels the monitor tap sits on the receive path,
  so it can see traffic while another process holds the exclusive HCI
  user channel. That has to be confirmed on the Pi's kernel. This code
  will not open the user channel or the raw command channel, because
  those are how a second program takes the adapter.
* Several monitor clients can be attached at once. Opening this feed
  does not stop ``btmon`` or another scanner.
"""
from __future__ import annotations

import struct

from .ble import AdvRecord, parse_advertising_frame

HCI_MON_EVENT_PKT = 3
_HCI_EV_LE_META = 0x3E
_SUB_LEGACY = 0x02
_SUB_EXTENDED = 0x0D
_RSSI_UNAVAILABLE = 127
_MAX_RECORD = 2048


class MonitorReassembler:
    """Collect a byte stream into HCI monitor records.

    Each record is a 6-byte little-endian header (opcode, adapter index,
    payload length) followed by the payload. A read from the monitor
    socket is usually one record; the buffer also accepts a partial read
    and a read that contains several records.
    """

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> list[tuple[int, int, bytes]]:
        self._buf.extend(data)
        out: list[tuple[int, int, bytes]] = []
        while len(self._buf) >= 6:
            opcode, index, length = struct.unpack_from("<HHH", self._buf, 0)
            if length > _MAX_RECORD:
                self._buf.clear()
                break
            if len(self._buf) < 6 + length:
                break
            payload = bytes(self._buf[6:6 + length])
            del self._buf[:6 + length]
            out.append((opcode, index, payload))
        return out


def iter_monitor_records(blob: bytes) -> list[tuple[int, int, bytes]]:
    """Parse a buffer that holds one or more complete monitor records."""
    return MonitorReassembler().feed(blob)


def advertising_from_event(opcode: int, payload: bytes) -> list[AdvRecord]:
    """Return Remote ID advertising records from one monitor payload.

    ``opcode`` is the monitor header opcode. Only HCI event packets are
    inspected, and only the two LE advertising subevents above. Every
    other opcode, including HCI commands, is ignored.
    """
    if opcode != HCI_MON_EVENT_PKT or len(payload) < 2:
        return []
    if payload[0] != _HCI_EV_LE_META:
        return []
    plen = payload[1]
    params = payload[2:2 + plen]
    if len(params) != plen or not params:
        return []
    sub = params[0]
    if sub == _SUB_LEGACY:
        return _legacy_reports(params)
    if sub == _SUB_EXTENDED:
        return _extended_reports(params)
    return []


def hci_index(device: str) -> int | None:
    """``hci0`` -> 0. Anything else selects every adapter on the socket."""
    if device.startswith("hci") and device[3:].isdigit():
        return int(device[3:])
    return None


def _legacy_reports(params: bytes) -> list[AdvRecord]:
    if len(params) < 2:
        return []
    count = params[1]
    off = 2
    found: list[AdvRecord] = []
    for _ in range(count):
        if off + 10 > len(params):
            break
        address = params[off + 2:off + 8]
        data_len = params[off + 8]
        end = off + 9 + data_len
        if end >= len(params):
            break
        data = params[off + 9:end]
        rssi = struct.unpack_from("<b", params, end)[0]
        off = end + 1
        rec = _record(address, data, rssi)
        if rec is not None:
            found.append(rec)
    return found


def _extended_reports(params: bytes) -> list[AdvRecord]:
    if len(params) < 2:
        return []
    count = params[1]
    off = 2
    found: list[AdvRecord] = []
    for _ in range(count):
        # Fixed report header through the data-length byte is 24 bytes.
        if off + 24 > len(params):
            break
        event_type = struct.unpack_from("<H", params, off)[0]
        address = params[off + 3:off + 9]
        rssi = struct.unpack_from("<b", params, off + 13)[0]
        data_len = params[off + 23]
        end = off + 24 + data_len
        if end > len(params):
            break
        data = params[off + 24:end]
        off = end
        # Bits 5-6 are data status. 0 means the payload is complete.
        if ((event_type >> 5) & 0x3) != 0:
            continue
        rec = _record(address, data, rssi)
        if rec is not None:
            found.append(rec)
    return found


def _record(address_le: bytes, data: bytes, rssi: int) -> AdvRecord | None:
    if len(address_le) != 6:
        return None
    # HCI addresses are little-endian on the wire.
    shown = ":".join(f"{b:02x}" for b in address_le[::-1])
    rssi_dbm = None if rssi == _RSSI_UNAVAILABLE else rssi
    return parse_advertising_frame(shown, data, rssi_dbm)
