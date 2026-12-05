"""Wi-Fi Remote ID parser for interfaces that are already in monitor mode.

ASTM F3411 carries broadcast Remote ID in two management-frame layouts:

* Beacon and probe response: a vendor specific information element
  (id 221) with the ASTM OUI ``FA:0B:BC`` and vendor type ``0x0D``.
  The element body is a one-byte counter followed by an ODID message
  or message pack. A pack with no counter is also accepted, because
  that layout cannot be confused with a shifted single message.
* NAN (Wi-Fi Aware): a public action frame, Wi-Fi Alliance OUI
  ``50:6F:9A``, OUI type ``0x13``. The service descriptor for
  ``org.opendroneid.remoteid`` carries the same counter plus message
  in its service info. A vendor attribute with the ASTM OUI is
  accepted as well.

This module never opens a socket and never touches an interface. The
passive runner in ``passive.py`` is the only place a receive descriptor
is opened, and only on a monitor interface someone else already set up.

Limits, so they are not discovered on the Pi:

* Only the channel the NIC is already tuned to is visible. Channel
  hops made by another program are followed, not chosen.
* The channel number is taken from the radiotap header the driver
  prepended. If that header has no channel field, the frequency is
  reported as unknown and the frame is still decoded.
* Frames the radiotap header marks as a bad FCS are not decoded.
* NAN optional fields are walked in Wi-Fi Aware order (binding bitmap,
  matching filter, service response filter, service info). If a sender
  uses a different layout, the ASTM OUI scan of the management body is
  the fallback. Confirm against a live capture; this was checked
  against the published frame layout, not against pev-01's driver.
* Joining a NAN cluster would transmit synchronization frames. Nothing
  here joins a cluster.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from ..f3411 import MESSAGE_SIZE, PACK_MAX_MESSAGES, RawMessage, decode_pack

ASTM_OUI = bytes.fromhex("fa0bbc")
VENDOR_TYPE = 0x0D
NAN_OUI = bytes.fromhex("506f9a")
NAN_OUI_TYPE = 0x13
NAN_SERVICE_NAME = "org.opendroneid.remoteid"
NAN_SERVICE_ID = hashlib.sha256(NAN_SERVICE_NAME.encode("ascii")).digest()[:6]
_ASTM_MARK = ASTM_OUI + bytes([VENDOR_TYPE])

# Radiotap field alignment and size for the bits that can appear before
# the channel and signal fields. Later bits do not change those offsets.
_RADIOTAP_EARLY = {
    0: (8, 8),  # TSFT
    1: (1, 1),  # Flags
    2: (1, 1),  # Rate
    3: (2, 4),  # Channel: freq u16, flags u16
    4: (2, 2),  # FHSS
    5: (1, 1),  # dBm antenna signal
}
_FCS_PRESENT = 0x10
_BAD_FCS = 0x40


@dataclass
class WifiFrame:
    freq_mhz: int | None
    rssi: int | None
    channel: int | None
    address: str | None
    messages: list[RawMessage]


def freq_to_channel(freq_mhz: int) -> int | None:
    """Map an 802.11 center frequency to a channel number, if it is a standard one."""
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472 and (freq_mhz - 2412) % 5 == 0:
        return 1 + (freq_mhz - 2412) // 5
    if 5000 < freq_mhz <= 6000 and freq_mhz % 5 == 0:
        channel = (freq_mhz - 5000) // 5
        if 1 <= channel <= 200:
            return channel
    return None


def parse_radiotap(buf: bytes) -> tuple[int, int | None, int | None, int] | None:
    """Return ``(header_len, freq_mhz, rssi, flags)`` or None if ``buf`` is not radiotap.

    ``flags`` is the radiotap Flags byte, or 0 when that field is absent.
    Frequency 0 is reported as None.
    """
    if len(buf) < 8 or buf[0] != 0:
        return None
    header_len = struct.unpack_from("<H", buf, 2)[0]
    if header_len < 8 or header_len > len(buf) or header_len > 512:
        return None
    words: list[int] = []
    off = 4
    while off + 4 <= header_len:
        word = struct.unpack_from("<I", buf, off)[0]
        words.append(word)
        off += 4
        if not (word & 0x80000000):
            break
    else:
        return None
    if not words:
        return None
    present = words[0]
    pos = off
    freq: int | None = None
    rssi: int | None = None
    flags = 0
    for bit in range(6):
        if not (present & (1 << bit)):
            continue
        align, size = _RADIOTAP_EARLY[bit]
        if align > 1:
            pos = (pos + align - 1) & ~(align - 1)
        if pos + size > header_len:
            break
        if bit == 1:
            flags = buf[pos]
        elif bit == 3:
            raw = struct.unpack_from("<H", buf, pos)[0]
            freq = raw or None
        elif bit == 5:
            rssi = struct.unpack_from("<b", buf, pos)[0]
        pos += size
    return header_len, freq, rssi, flags


def parse_wifi_frame(buf: bytes) -> WifiFrame | None:
    """Pull Remote ID messages out of one monitor-mode frame.

    Returns a ``WifiFrame`` with an empty message list when the frame is
    readable but carries no Remote ID, so the caller can still log the
    channel. Returns None when ``buf`` is not a radiotap frame and not a
    plausible management frame.
    """
    radiotap = parse_radiotap(buf)
    if radiotap is not None:
        header_len, freq, rssi, flags = radiotap
        mac = buf[header_len:]
        channel = freq_to_channel(freq) if freq else None
        if flags & _BAD_FCS:
            return WifiFrame(freq, rssi, channel, None, [])
        if flags & _FCS_PRESENT and len(mac) >= 4:
            mac = mac[:-4]
    else:
        if not _plausible_mgmt(buf):
            return None
        freq, rssi, channel = None, None, None
        mac = buf
    split = _split_mgmt(mac)
    if split is None:
        return WifiFrame(freq, rssi, channel, None, [])
    address, body, subtype = split
    payload: bytes | None = None
    if subtype in (5, 8):
        payload = _from_tagged(body)
    elif subtype == 13:
        payload = _from_action(body)
    if payload is None:
        payload = _find_astm(body)
    messages = _decode(payload) if payload else []
    if not messages:
        return WifiFrame(freq, rssi, channel, None, [])
    return WifiFrame(freq, rssi, channel, address, messages)


def extract_wifi_payload(buf: bytes) -> bytes | None:
    """Return the ODID bytes from a vendor body or a NAN service info.

    F3411 puts a one-byte counter in front of the message. A buffer that is
    exactly that counter plus one complete blob uses the counter. A message
    pack is also accepted with no counter, and with bytes after it, because
    the pack header carries its own length. A single message with no counter
    is accepted only when it fills ``buf`` exactly, so a one-byte shift of a
    real message is not treated as a different message.
    """
    if not buf:
        return None
    counted = _take(buf[1:]) if len(buf) > 1 else None
    direct = _take(buf)
    counted_exact = counted is not None and len(buf) == len(counted) + 1
    direct_exact = direct is not None and len(buf) == len(direct)
    if counted_exact and not direct_exact:
        return counted
    if direct_exact and not counted_exact:
        return direct
    if counted_exact and direct_exact:
        # Both fill the buffer. A pack after a counter is the spec layout.
        # Two single-message readings mean the first byte is itself a
        # plausible header, so keep the unshifted message.
        if counted is not None and (counted[0] >> 4) == 0xF:
            return counted
        return direct
    if counted is not None and (counted[0] >> 4) == 0xF:
        return counted
    if direct is not None and (direct[0] >> 4) == 0xF:
        return direct
    return None


def _take(buf: bytes) -> bytes | None:
    length = _odid_len(buf)
    if length is None:
        return None
    chunk = buf[:length]
    try:
        messages = decode_pack(chunk)
    except ValueError:
        return None
    if not _plausible(messages):
        return None
    return chunk


def _odid_len(buf: bytes) -> int | None:
    if not buf:
        return None
    kind = buf[0] >> 4
    version = buf[0] & 0x0F
    if version not in (1, 2):
        return None
    if kind == 0xF:
        if len(buf) < 3 or buf[1] != MESSAGE_SIZE:
            return None
        count = buf[2]
        if not 1 <= count <= PACK_MAX_MESSAGES:
            return None
        need = 3 + count * MESSAGE_SIZE
        if len(buf) < need:
            return None
        return need
    if kind > 5 or len(buf) < MESSAGE_SIZE:
        return None
    return MESSAGE_SIZE


def _plausible(messages: list[RawMessage]) -> bool:
    if not messages:
        return False
    for msg in messages:
        if msg.kind == "UNKNOWN" or msg.proto_version not in (1, 2):
            return False
        if msg.kind == "BASIC_ID":
            uas = msg.data.get("uas_id") or ""
            if not uas or any(ord(ch) < 32 or ord(ch) > 126 for ch in uas):
                return False
        elif msg.kind == "LOCATION":
            lat = msg.data.get("latitude")
            lon = msg.data.get("longitude")
            if not isinstance(lat, float) or not isinstance(lon, float):
                return False
            if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
                return False
    return True


def _decode(payload: bytes) -> list[RawMessage]:
    try:
        return decode_pack(payload)
    except ValueError:
        return []


def _plausible_mgmt(mac: bytes) -> bool:
    if len(mac) < 24:
        return False
    fc = struct.unpack_from("<H", mac, 0)[0]
    if fc & 0x3:
        return False
    if ((fc >> 2) & 0x3) != 0:
        return False
    return ((fc >> 4) & 0xF) in (5, 8, 13)


def _split_mgmt(mac: bytes) -> tuple[str, bytes, int] | None:
    if not _plausible_mgmt(mac):
        return None
    fc = struct.unpack_from("<H", mac, 0)[0]
    if (fc >> 14) & 1:
        return None
    subtype = (fc >> 4) & 0xF
    header = 24 + (4 if (fc >> 15) & 1 else 0)
    if len(mac) < header:
        return None
    address = ":".join(f"{b:02x}" for b in mac[10:16])
    return address, mac[header:], subtype


def _from_tagged(body: bytes) -> bytes | None:
    """Beacon or probe response: fixed 12 bytes, then information elements."""
    if len(body) < 12:
        return None
    ies = body[12:]
    i = 0
    while i + 2 <= len(ies):
        eid = ies[i]
        elen = ies[i + 1]
        if i + 2 + elen > len(ies):
            break
        ie = ies[i + 2:i + 2 + elen]
        if eid == 221 and len(ie) >= 4 and ie[:3] == ASTM_OUI and ie[3] == VENDOR_TYPE:
            payload = extract_wifi_payload(ie[4:])
            if payload is not None:
                return payload
        i += 2 + elen
    return None


def _from_action(body: bytes) -> bytes | None:
    if len(body) < 6 or body[0] != 0x04 or body[1] != 0x09:
        return None
    if body[2:5] != NAN_OUI or body[5] != NAN_OUI_TYPE:
        return None
    attrs = body[6:]
    i = 0
    while i + 3 <= len(attrs):
        aid = attrs[i]
        alen = struct.unpack_from("<H", attrs, i + 1)[0]
        start = i + 3
        if alen > 512 or start + alen > len(attrs):
            break
        attr = attrs[start:start + alen]
        if aid == 0x03:
            info = _service_info(attr)
            if info:
                payload = extract_wifi_payload(info)
                if payload is not None:
                    return payload
        elif aid == 221 and len(attr) >= 4 and attr[:3] == ASTM_OUI and attr[3] == VENDOR_TYPE:
            payload = extract_wifi_payload(attr[4:])
            if payload is not None:
                return payload
        i = start + alen
    return None


def _service_info(body: bytes) -> bytes | None:
    """Service info from a NAN Service Descriptor attribute body.

    Optional fields follow the Wi-Fi Aware order. The service id must be
    the first six bytes of SHA-256(``org.opendroneid.remoteid``).
    """
    if len(body) < 9 or body[:6] != NAN_SERVICE_ID:
        return None
    control = body[8]
    off = 9
    if control & 0x80:
        off += 2
    if control & 0x08:
        if off >= len(body):
            return None
        off += 1 + body[off]
    if control & 0x10:
        if off >= len(body):
            return None
        off += 1 + body[off]
    if not (control & 0x20):
        return None
    if off >= len(body):
        return None
    slen = body[off]
    off += 1
    if slen == 0 or off + slen > len(body):
        return None
    return body[off:off + slen]


def _find_astm(body: bytes) -> bytes | None:
    start = 0
    while True:
        found = body.find(_ASTM_MARK, start)
        if found < 0:
            return None
        payload = extract_wifi_payload(body[found + len(_ASTM_MARK):])
        if payload is not None:
            return payload
        start = found + 1
