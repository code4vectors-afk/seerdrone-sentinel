"""ASTM F3411 (Open Drone ID) broadcast Remote ID codec.

Wire format ported field-by-field from the normative reference implementation
(opendroneid/opendroneid-core-c, libopendroneid/opendroneid.h packed structs and
opendroneid.c encode/decode functions, Apache-2.0). Every scale factor and
sentinel value below traces to that source:

    SPEED_DIV = {0.25, 0.75}   VSPEED_DIV = 0.5
    LATLON_MULT = 10_000_000   ALT_DIV = 0.5   ALT_ADDER = 1000
    ODID_PROTOCOL_VERSION = 2  ODID_MESSAGE_SIZE = 25  ODID_PACK_MAX_MESSAGES = 9
    INV_DIR = 361  INV_SPEED_H = 255  INV_SPEED_V = 63  INV_TIMESTAMP = 0xFFFF

Decode-only by default. `encode_*` exists solely so the test suite and the
software simulator can produce spec-valid message packs without a radio.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field, asdict
from typing import Any

PROTOCOL_VERSION = 2
MESSAGE_SIZE = 25
PACK_MAX_MESSAGES = 9
ID_SIZE = 20
STR_SIZE = 23

MSG_BASIC_ID = 0x0
MSG_LOCATION = 0x1
MSG_AUTH = 0x2
MSG_SELF_ID = 0x3
MSG_SYSTEM = 0x4
MSG_OPERATOR_ID = 0x5
MSG_PACKED = 0xF

MSG_NAMES = {
    MSG_BASIC_ID: "BASIC_ID", MSG_LOCATION: "LOCATION", MSG_AUTH: "AUTH",
    MSG_SELF_ID: "SELF_ID", MSG_SYSTEM: "SYSTEM", MSG_OPERATOR_ID: "OPERATOR_ID",
}

STATUS = {0: "UNDECLARED", 1: "GROUND", 2: "AIRBORNE", 3: "EMERGENCY",
          4: "REMOTE_ID_SYSTEM_FAILURE"}
UA_TYPE = {0: "NONE", 1: "AEROPLANE", 2: "HELICOPTER_OR_MULTIROTOR", 3: "GYROPLANE",
           4: "HYBRID_LIFT", 5: "ORNITHOPTER", 6: "GLIDER", 7: "KITE",
           8: "FREE_BALLOON", 9: "CAPTIVE_BALLOON", 10: "AIRSHIP",
           11: "FREE_FALL_PARACHUTE", 12: "ROCKET", 13: "TETHERED_POWERED_AIRCRAFT",
           14: "GROUND_OBSTACLE", 15: "OTHER"}
ID_TYPE = {0: "NONE", 1: "SERIAL_NUMBER", 2: "CAA_REGISTRATION_ID",
           3: "UTM_ASSIGNED_UUID", 4: "SPECIFIC_SESSION_ID"}
OP_LOCATION_TYPE = {0: "TAKEOFF", 1: "LIVE_GNSS", 2: "FIXED", 3: "RESERVED"}

INV_ALT = -1000.0
INV_DIR = 361.0
INV_SPEED_H = 255.0
INV_SPEED_V = 63.0
INV_TIMESTAMP = 0xFFFF


def _i32(b: bytes, off: int) -> int:
    return struct.unpack_from("<i", b, off)[0]


def _u16(b: bytes, off: int) -> int:
    return struct.unpack_from("<H", b, off)[0]


def _u32(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def _s8(v: int) -> int:
    return v - 256 if v > 127 else v


def _ascii(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()


@dataclass
class RawMessage:
    """One decoded 25-byte message. `data` holds only the fields valid for `kind`."""
    kind: str
    proto_version: int
    raw_hex: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "proto": self.proto_version,
                "raw": self.raw_hex, "data": self.data}


def decode_message(raw: bytes) -> RawMessage:
    if len(raw) != MESSAGE_SIZE:
        raise ValueError(f"message must be {MESSAGE_SIZE} bytes, got {len(raw)}")
    msg_type = raw[0] >> 4
    proto = raw[0] & 0x0F
    hexs = raw.hex()

    if msg_type == MSG_BASIC_ID:
        return RawMessage("BASIC_ID", proto, hexs, {
            "id_type": ID_TYPE.get(raw[1] >> 4, f"RESERVED_{raw[1] >> 4}"),
            "ua_type": UA_TYPE.get(raw[1] & 0x0F, f"RESERVED_{raw[1] & 0x0F}"),
            "uas_id": _ascii(raw[2:22]),
        })

    if msg_type == MSG_LOCATION:
        ew = (raw[1] >> 1) & 0x01
        speed_mult = raw[1] & 0x01
        speed_h = (raw[3] * 0.75 + 255 * 0.25) if speed_mult else raw[3] * 0.25
        baro_raw, geo_raw, height_raw = _u16(raw, 13), _u16(raw, 15), _u16(raw, 17)
        return RawMessage("LOCATION", proto, hexs, {
            "status": STATUS.get(raw[1] >> 4, "RESERVED"),
            "height_ref": "OVER_GROUND" if (raw[1] >> 2) & 1 else "OVER_TAKEOFF",
            "direction_deg": raw[2] + (180 if ew else 0),
            "speed_h_mps": round(speed_h, 2),
            "speed_v_mps": round(_s8(raw[4]) * 0.5, 2),
            "latitude": _i32(raw, 5) / 1e7,
            "longitude": _i32(raw, 9) / 1e7,
            "alt_baro_m": baro_raw * 0.5 - 1000 if baro_raw else INV_ALT,
            "alt_geo_m": geo_raw * 0.5 - 1000 if geo_raw else INV_ALT,
            "height_m": height_raw * 0.5 - 1000 if height_raw else INV_ALT,
            "horiz_acc": raw[19] & 0x0F,
            "vert_acc": raw[19] >> 4,
            "speed_acc": raw[20] & 0x0F,
            "baro_acc": raw[20] >> 4,
            "timestamp_s": (_u16(raw, 21) / 10) if _u16(raw, 21) != INV_TIMESTAMP else None,
            "ts_acc": raw[23] & 0x0F,
        })

    if msg_type == MSG_SYSTEM:
        la_raw, lo_raw = _i32(raw, 2), _i32(raw, 6)
        ceiling, floor = _u16(raw, 13), _u16(raw, 15)
        return RawMessage("SYSTEM", proto, hexs, {
            "operator_location_type": OP_LOCATION_TYPE.get(raw[1] & 0x03, "RESERVED"),
            "classification_type": (raw[1] >> 2) & 0x07,
            "operator_latitude": la_raw / 1e7,
            "operator_longitude": lo_raw / 1e7,
            "area_count": _u16(raw, 10),
            "area_radius_m": raw[12] * 10,
            "area_ceiling_m": ceiling * 0.5 - 1000 if ceiling else INV_ALT,
            "area_floor_m": floor * 0.5 - 1000 if floor else INV_ALT,
            "eu_category": raw[17] >> 4,
            "eu_class": raw[17] & 0x0F,
            "operator_alt_geo_m": (_u16(raw, 18) * 0.5 - 1000) if _u16(raw, 18) else INV_ALT,
            "timestamp_s": _u32(raw, 20),
        })

    if msg_type == MSG_OPERATOR_ID:
        return RawMessage("OPERATOR_ID", proto, hexs, {
            "operator_id_type": raw[1], "operator_id": _ascii(raw[2:22]),
        })

    if msg_type == MSG_SELF_ID:
        return RawMessage("SELF_ID", proto, hexs, {
            "desc_type": raw[1], "description": _ascii(raw[2:25]),
        })

    if msg_type == MSG_AUTH:
        page = raw[1] & 0x0F
        return RawMessage("AUTH", proto, hexs, {
            "auth_type": raw[1] >> 4, "page": page,
            "last_page_index": raw[2] if page == 0 else None,
            "length": raw[3] if page == 0 else None,
            "timestamp": _u32(raw, 4) if page == 0 else None,
            "auth_data_hex": (raw[8:25] if page == 0 else raw[2:25]).hex(),
        })

    return RawMessage("UNKNOWN", proto, hexs, {"message_type": hex(msg_type)})


def decode_pack(blob: bytes) -> list[RawMessage]:
    """Decode whatever arrived over the air into a list of RawMessage.

    Accepts a 25-byte single message, a message pack (byte 0 high nibble 0xF),
    or a concatenation of 25-byte messages.
    """
    out: list[RawMessage] = []
    if not blob:
        return out
    if (blob[0] >> 4) == MSG_PACKED and len(blob) >= 3:
        single, count = blob[1], blob[2]
        if single != MESSAGE_SIZE:
            raise ValueError(f"unsupported single message size {single}")
        body = blob[3:]
        for i in range(min(count, PACK_MAX_MESSAGES)):
            chunk = body[i * single:(i + 1) * single]
            if len(chunk) == MESSAGE_SIZE:
                out.append(decode_message(chunk))
        return out
    for i in range(0, len(blob) - MESSAGE_SIZE + 1, MESSAGE_SIZE):
        out.append(decode_message(blob[i:i + MESSAGE_SIZE]))
    return out


# --------------------------------------------------------------------------- #
# Encoders: used only by the simulator and the test suite. No RF path exists
# anywhere in this project; these emit bytes, and bytes go to a file or a pipe.
# --------------------------------------------------------------------------- #

def _pack_u8(v: float, lo: int = 0, hi: int = 255) -> int:
    return max(lo, min(hi, int(round(v))))


def encode_basic_id(uas_id: str, id_type: int = 1, ua_type: int = 2) -> bytes:
    b = bytearray(MESSAGE_SIZE)
    b[0] = (MSG_BASIC_ID << 4) | PROTOCOL_VERSION
    b[1] = ((id_type & 0x0F) << 4) | (ua_type & 0x0F)
    raw = uas_id.encode("ascii")[:ID_SIZE]
    b[2:2 + len(raw)] = raw
    return bytes(b)


def encode_location(*, status: int = 2, latitude: float, longitude: float,
                    alt_geo_m: float = 0.0, height_m: float = 0.0,
                    alt_baro_m: float = 0.0, direction_deg: float = 0.0,
                    speed_h_mps: float = 0.0, speed_v_mps: float = 0.0,
                    height_over_ground: bool = True, timestamp_s: float | None = None) -> bytes:
    b = bytearray(MESSAGE_SIZE)
    b[0] = (MSG_LOCATION << 4) | PROTOCOL_VERSION
    if speed_h_mps <= 255 * 0.25:
        mult, spd = 0, _pack_u8(speed_h_mps / 0.25)
    else:
        mult, spd = 1, _pack_u8((speed_h_mps - 255 * 0.25) / 0.75)
    d = int(round(direction_deg)) % 360
    ew = 1 if d >= 180 else 0
    b[1] = (mult & 1) | ((ew & 1) << 1) | ((1 if height_over_ground else 0) << 2) | ((status & 0x0F) << 4)
    b[2] = (d - 180) if ew else d
    b[3] = spd
    b[4] = _pack_u8(round(speed_v_mps / 0.5), -128, 127) & 0xFF
    struct.pack_into("<i", b, 5, int(round(latitude * 1e7)))
    struct.pack_into("<i", b, 9, int(round(longitude * 1e7)))
    struct.pack_into("<H", b, 13, max(0, int(round((alt_baro_m + 1000) / 0.5))))
    struct.pack_into("<H", b, 15, max(0, int(round((alt_geo_m + 1000) / 0.5))))
    struct.pack_into("<H", b, 17, max(0, int(round((height_m + 1000) / 0.5))))
    b[19] = 0x0A
    b[20] = 0x0A
    struct.pack_into("<H", b, 21, INV_TIMESTAMP if timestamp_s is None
                     else _pack_u8(round(timestamp_s * 10), 0, 0xFFFF))
    b[23] = 0x01
    return bytes(b)


def encode_system(*, operator_latitude: float, operator_longitude: float,
                  operator_location_type: int = 1, area_count: int = 1,
                  area_radius_m: int = 0, operator_alt_geo_m: float = 0.0,
                  timestamp_s: int = 0) -> bytes:
    b = bytearray(MESSAGE_SIZE)
    b[0] = (MSG_SYSTEM << 4) | PROTOCOL_VERSION
    b[1] = (operator_location_type & 0x03)
    struct.pack_into("<i", b, 2, int(round(operator_latitude * 1e7)))
    struct.pack_into("<i", b, 6, int(round(operator_longitude * 1e7)))
    struct.pack_into("<H", b, 10, area_count)
    b[12] = _pack_u8(area_radius_m // 10)
    struct.pack_into("<H", b, 17 - 4, 0)  # area_ceiling at 13, area_floor at 15
    struct.pack_into("<H", b, 18, max(0, int(round((operator_alt_geo_m + 1000) / 0.5))))
    struct.pack_into("<I", b, 20, timestamp_s)
    return bytes(b)


def encode_operator_id(operator_id: str, op_id_type: int = 0) -> bytes:
    b = bytearray(MESSAGE_SIZE)
    b[0] = (MSG_OPERATOR_ID << 4) | PROTOCOL_VERSION
    b[1] = op_id_type
    raw = operator_id.encode("ascii")[:ID_SIZE]
    b[2:2 + len(raw)] = raw
    return bytes(b)


def encode_self_id(desc: str, desc_type: int = 0) -> bytes:
    b = bytearray(MESSAGE_SIZE)
    b[0] = (MSG_SELF_ID << 4) | PROTOCOL_VERSION
    b[1] = desc_type
    raw = desc.encode("ascii")[:STR_SIZE]
    b[2:2 + len(raw)] = raw
    return bytes(b)


def encode_pack(messages: list[bytes]) -> bytes:
    if not 1 <= len(messages) <= PACK_MAX_MESSAGES:
        raise ValueError(f"pack holds 1..{PACK_MAX_MESSAGES} messages")
    for m in messages:
        if len(m) != MESSAGE_SIZE:
            raise ValueError("each message must be 25 bytes")
    head = bytes([(MSG_PACKED << 4) | PROTOCOL_VERSION, MESSAGE_SIZE, len(messages)])
    return head + b"".join(messages)
