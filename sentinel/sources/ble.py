"""Bluetooth Low Energy advertising parser (ASTM F3411 transport 1).

F3411 over Bluetooth 4 legacy advertising carries the ODID message pack in an
AD structure of type 0x16 (Service Data - 16-bit UUID) with the Wi-Fi Alliance
Remote ID service UUID 0xFFFA followed by application code 0x0D. This module
parses advertising payloads that were already captured (HCI, btmon, a sniffer
dump) -- it opens no radio.

UUID byte order is little-endian on the air (FA FF on the wire for 0xFFFA),
which is what the check below expects.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

AD_TYPE_SERVICE_DATA_16 = 0x16
AD_TYPE_SERVICE_DATA_32 = 0x20
REMOTE_ID_UUID = 0xFFFA
ODID_APP_CODE = 0x0D


@dataclass
class AdvRecord:
    address: str
    rssi_dbm: int | None
    app_code: int
    payload: bytes


def iter_ad_structures(data: bytes):
    """Yield (ad_type, ad_data) from a raw BLE advertising payload."""
    i = 0
    while i < len(data):
        length = data[i]
        if length == 0:
            break
        if i + 1 + length > len(data):
            break
        ad_type = data[i + 1]
        yield ad_type, data[i + 2:i + 1 + length]
        i += 1 + length


def extract_remote_id(data: bytes) -> bytes | None:
    """Return the ODID message pack from a BLE advertising payload, or None."""
    for ad_type, ad in iter_ad_structures(data):
        if ad_type not in (AD_TYPE_SERVICE_DATA_16, AD_TYPE_SERVICE_DATA_32):
            continue
        if ad_type == AD_TYPE_SERVICE_DATA_16:
            if len(ad) < 3:
                continue
            uuid = struct.unpack_from("<H", ad, 0)[0]
            body = ad[2:]
        else:
            if len(ad) < 5:
                continue
            uuid = struct.unpack_from("<I", ad, 0)[0] & 0xFFFF
            body = ad[4:]
        if uuid != REMOTE_ID_UUID or not body:
            continue
        if body[0] != ODID_APP_CODE:
            continue
        return body[1:]
    return None


def parse_advertising_frame(address: str, advertising_data: bytes,
                            rssi_dbm: int | None = None) -> AdvRecord | None:
    payload = extract_remote_id(advertising_data)
    if payload is None:
        return None
    return AdvRecord(address=address, rssi_dbm=rssi_dbm,
                     app_code=ODID_APP_CODE, payload=payload)
