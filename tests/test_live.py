"""Live adapters, passive-mode policy, and ntfy notifications.

No test opens a real radio. Recorded bytes go through the same parsers
the live path uses, and the passive session is given a fake OS gate.
"""
from __future__ import annotations

import json
import pathlib
import struct

import pytest

from sentinel.cli import main
from sentinel.config import load_config
from sentinel.effector import (
    Authorization, AuthorizationRequired, Cue, NtfyEffector, build,
)
from sentinel.f3411 import decode_message, encode_basic_id, encode_location, encode_pack, encode_system
from sentinel.fusion import Fence, Tracker
from sentinel.sources import blobs, sim
from sentinel.sources.hci import (
    MonitorReassembler, advertising_from_event, iter_monitor_records,
)
from sentinel.sources.passive import (
    BleSource, PassiveCapture, PassiveError, ReadOnlyHandle, SystemGate,
    open_passive_wifi,
)
from sentinel.sources.wifi import NAN_SERVICE_ID, freq_to_channel, parse_radiotap, parse_wifi_frame

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _pack(uas: str = "REPLAY00000000000001") -> bytes:
    return encode_pack([
        encode_basic_id(uas),
        encode_location(latitude=0.02, longitude=0.01, height_m=40.0, status=2),
    ])


def _radiotap(freq: int, rssi: int, *, fcs: bool = False, bad: bool = False) -> bytes:
    present = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)
    flags = (0x10 if fcs else 0) | (0x40 if bad else 0)
    hdr = bytearray(15)
    struct.pack_into("<H", hdr, 2, 15)
    struct.pack_into("<I", hdr, 4, present)
    hdr[8] = flags
    struct.pack_into("<HH", hdr, 10, freq, 0x0080)
    struct.pack_into("<b", hdr, 14, rssi)
    return bytes(hdr)


def _mgmt(fc: int, addr: str = "c4:11:22:33:44:02") -> bytes:
    mac = bytes(int(part, 16) for part in addr.split(":"))
    return struct.pack("<H", fc) + b"\x00\x00" + b"\xff" * 6 + mac + mac + b"\x00\x00"


def _vendor(payload: bytes) -> bytes:
    body = bytes.fromhex("fa0bbc0d") + payload
    return bytes([221, len(body)]) + body


def wifi_beacon(pack: bytes, *, freq: int = 2437, rssi: int = -62, counter: int = 4,
                fc: int = 0x0080, fcs: bool = False, bad_fcs: bool = False,
                with_counter: bool = True) -> bytes:
    payload = (bytes([counter]) + pack) if with_counter else pack
    body = b"\x00" * 12 + bytes([0, 4]) + b"test" + _vendor(payload)
    frame = _radiotap(freq, rssi, fcs=fcs, bad=bad_fcs) + _mgmt(fc) + body
    if fcs:
        frame += b"\xa1\xb2\xc3\xd4"
    return frame


def data_frame(freq: int) -> bytes:
    return _radiotap(freq, -40) + struct.pack("<H", 0x0008) + b"\x00" * 22


def ble_wrap(message: bytes) -> bytes:
    ad = bytes([0xFA, 0xFF, 0x0D]) + message
    return bytes([len(ad) + 1, 0x16]) + ad


def legacy_event(adv: bytes, address: bytes, rssi: int) -> bytes:
    report = bytes([0x00, 0x00]) + address[::-1] + bytes([len(adv)]) + adv + bytes([rssi & 0xFF])
    params = bytes([0x02, 0x01]) + report
    return bytes([0x3E, len(params)]) + params


def extended_event(adv: bytes, address: bytes, rssi: int, *, complete: bool = True) -> bytes:
    event_type = 0x0010 if complete else 0x0020
    report = struct.pack("<H", event_type) + bytes([0x00]) + address[::-1]
    report += bytes([0x01, 0x02, 0xFF, 0x7F, rssi & 0xFF])
    report += struct.pack("<H", 0) + bytes([0x00]) + b"\x00" * 6
    report += bytes([len(adv)]) + adv
    params = bytes([0x0D, 0x01]) + report
    assert len(params) < 256
    return bytes([0x3E, len(params)]) + params


def monitor_event(index: int, event: bytes) -> bytes:
    return struct.pack("<HHH", 3, index, len(event)) + event


class FakeHandle:
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = list(chunks)
        self.closed = False
        self.timeout = None

    def recv(self, nbytes: int) -> bytes:
        if not self.chunks:
            raise TimeoutError()
        return self.chunks.pop(0)

    def settimeout(self, seconds):
        self.timeout = seconds

    def fileno(self) -> int:
        return -1

    def close(self) -> None:
        self.closed = True


class ScriptedGate:
    def __init__(self, chunks: list[bytes], typ: str = "803") -> None:
        self.chunks = list(chunks)
        self.typ = typ
        self.ops: list[tuple] = []
        self.handle: FakeHandle | None = None

    def read_text(self, path: str) -> str:
        self.ops.append(("read", path))
        if path.endswith("/address"):
            return "00:11:22:33:44:55\n"
        return self.typ + "\n"

    def open_packet(self, iface: str) -> FakeHandle:
        self.ops.append(("packet", iface))
        self.handle = FakeHandle(self.chunks)
        return self.handle

    def open_hci_monitor(self) -> FakeHandle:
        self.ops.append(("hci",))
        self.handle = FakeHandle(self.chunks)
        return self.handle


def _take_all(readable, _writers, _errors, _timeout):
    return (list(readable), [], [])


# --------------------------------------------------------------------------- #
# Wi-Fi parser
# --------------------------------------------------------------------------- #

def test_freq_to_channel():
    assert freq_to_channel(2412) == 1
    assert freq_to_channel(2437) == 6
    assert freq_to_channel(2472) == 13
    assert freq_to_channel(2484) == 14
    assert freq_to_channel(5180) == 36
    assert freq_to_channel(5745) == 149
    assert freq_to_channel(2413) is None
    assert freq_to_channel(0) is None


def test_radiotap_tsft_does_not_shift_the_channel():
    buf = bytearray(20)
    struct.pack_into("<H", buf, 2, 20)
    struct.pack_into("<I", buf, 4, 0x00000009)  # TSFT + channel
    struct.pack_into("<H", buf, 16, 5180)
    header_len, freq, rssi, flags = parse_radiotap(bytes(buf))
    assert (header_len, freq, rssi, flags) == (20, 5180, None, 0)
    assert freq_to_channel(freq) == 36


@pytest.mark.parametrize("fc", [0x0080, 0x0050])
def test_beacon_and_probe_roundtrip(fc):
    pack = _pack()
    parsed = parse_wifi_frame(wifi_beacon(pack, fc=fc, fcs=True))
    assert parsed is not None
    assert parsed.channel == 6
    assert parsed.freq_mhz == 2437
    assert parsed.rssi == -62
    assert parsed.address == "c4:11:22:33:44:02"
    assert [m.kind for m in parsed.messages] == ["BASIC_ID", "LOCATION"]
    assert parsed.messages[0].data["uas_id"] == "REPLAY00000000000001"


def test_pack_without_counter_still_decodes():
    parsed = parse_wifi_frame(wifi_beacon(_pack("NOCOUNTER00000000001"), with_counter=False))
    assert parsed is not None
    assert parsed.messages[0].data["uas_id"] == "NOCOUNTER00000000001"


def test_nan_service_descriptor():
    message = encode_basic_id("NAN00000000000000001")
    info = bytes([3]) + message
    control = 0xA0  # service info + binding bitmap
    sda = NAN_SERVICE_ID + bytes([0x01, 0x00, control]) + b"\x00\x00" + bytes([len(info)]) + info
    attr = bytes([0x03]) + struct.pack("<H", len(sda)) + sda
    action = bytes.fromhex("0409506f9a13") + attr
    frame = _radiotap(2437, -58) + _mgmt(0x00D0) + action
    parsed = parse_wifi_frame(frame)
    assert parsed is not None
    assert parsed.messages[0].data["uas_id"] == "NAN00000000000000001"
    assert parsed.channel == 6


def test_astm_fallback_inside_a_non_nan_action():
    pack = _pack("FALLBACK000000000001")
    blob = bytes.fromhex("fa0bbc0d") + bytes([9]) + pack
    body = bytes([0x7F, 0x00]) + blob + b"\x00\x00"
    frame = _radiotap(5745, -66) + _mgmt(0x00D0) + body
    parsed = parse_wifi_frame(frame)
    assert parsed is not None
    assert parsed.channel == 149
    assert parsed.messages[0].data["uas_id"] == "FALLBACK000000000001"


def test_bad_fcs_is_not_decoded():
    parsed = parse_wifi_frame(wifi_beacon(_pack(), bad_fcs=True))
    assert parsed is not None
    assert parsed.messages == []
    assert parsed.channel == 6


def test_non_management_frame_still_reports_channel():
    parsed = parse_wifi_frame(data_frame(2412))
    assert parsed is not None
    assert parsed.messages == []
    assert parsed.channel == 1


def test_short_vendor_element_is_ignored():
    ie = bytes([221, 6]) + bytes.fromhex("fa0bbc0d0102")
    frame = _radiotap(2437, -50) + _mgmt(0x0080) + b"\x00" * 12 + ie
    parsed = parse_wifi_frame(frame)
    assert parsed is not None
    assert parsed.messages == []


# --------------------------------------------------------------------------- #
# HCI monitor parser
# --------------------------------------------------------------------------- #

def test_legacy_hci_report_roundtrip():
    message = encode_basic_id("LEGACY00000000000001")
    adv = ble_wrap(message)
    assert len(adv) <= 31
    event = legacy_event(adv, bytes.fromhex("c41122334402"), -70)
    found = advertising_from_event(3, event)
    assert len(found) == 1
    assert found[0].address == "c4:11:22:33:44:02"
    assert found[0].rssi_dbm == -70
    assert found[0].payload == message


def test_extended_hci_report_roundtrip():
    adv = bytes.fromhex(sim.build_frames(sim.ScenarioConfig("intruder", steps=1))[0]["hex"])
    assert len(adv) > 31
    event = extended_event(adv, bytes.fromhex("112233445566"), -64)
    found = advertising_from_event(3, event)
    assert len(found) == 1
    assert found[0].address == "11:22:33:44:55:66"
    assert found[0].payload[0] == 0xF2


def test_incomplete_extended_report_is_ignored():
    adv = ble_wrap(encode_basic_id("PARTIAL0000000000001"))
    event = extended_event(adv, bytes.fromhex("112233445566"), -40, complete=False)
    assert advertising_from_event(3, event) == []


def test_monitor_reassembly_and_adapter_filter():
    message = encode_basic_id("HCI00000000000000001")
    adv = ble_wrap(message)
    addr = bytes.fromhex("aabbccddeeff")
    good = monitor_event(0, legacy_event(adv, addr, -61))
    other = monitor_event(1, legacy_event(adv, addr, -90))
    asm = MonitorReassembler()
    assert asm.feed(good[:5]) == []
    assert len(asm.feed(good[5:] + other)) == 2
    command = struct.pack("<HHH", 2, 0, 3) + b"\x01\x02\x03"
    source = BleSource("hci0", FakeHandle([command + good + other]))
    frames = source.read_frames()
    assert len(frames) == 1
    assert frames[0].address == "aa:bb:cc:dd:ee:ff"
    assert frames[0].rssi == -61
    assert frames[0].messages[0].data["uas_id"] == "HCI00000000000000001"
    assert advertising_from_event(2, b"\x01\x02\x03") == []


def test_replay_recorded_frames_through_live_parsers(tmp_path):
    pack = _pack("JSONL000000000000001")
    wifi = wifi_beacon(pack, freq=2437)
    adv = ble_wrap(encode_basic_id("JSONLBLE000000000001"))
    hci = monitor_event(0, legacy_event(adv, bytes.fromhex("c41122334402"), -70))
    path = tmp_path / "capture.jsonl"
    path.write_text(
        json.dumps({"ts": 10.0, "transport": "wifi", "hex": wifi.hex()}) + "\n"
        + json.dumps({"ts": 11.0, "transport": "hci_mon", "hex": hci.hex()}) + "\n",
        encoding="utf-8",
    )
    frames = list(blobs.iter_frames(str(path)))
    assert [f.transport for f in frames] == ["wifi", "ble_adv"]
    assert frames[0].channel == 6
    assert frames[0].freq_mhz == 2437
    assert frames[0].messages[0].data["uas_id"] == "JSONL000000000000001"
    assert frames[1].address == "c4:11:22:33:44:02"
    assert frames[1].messages[0].data["uas_id"] == "JSONLBLE000000000001"
    # The iterator really called the live parsers (channel only exists after radiotap).
    assert iter_monitor_records(hci)


# --------------------------------------------------------------------------- #
# Passive policy: no interface or channel changes
# --------------------------------------------------------------------------- #

def test_passive_mode_issues_no_interface_or_channel_changes():
    pack = _pack()
    gate = ScriptedGate([
        wifi_beacon(pack, freq=2437),
        data_frame(2437),
        data_frame(2412),
    ])
    cap = PassiveCapture(gate)
    cap.add_wifi("wlan1")
    assert gate.ops == [("read", "/sys/class/net/wlan1/type"), ("packet", "wlan1")]

    first = cap.poll(0.1, wait=_take_all)
    assert len(first) == 1
    assert first[0].channel == 6
    assert first[0].messages[0].data["uas_id"] == "REPLAY00000000000001"
    assert cap.channels.events == [("wlan1", 6, 2437)]

    assert cap.poll(0.1, wait=_take_all) == []
    assert cap.channels.events == [("wlan1", 6, 2437)]

    assert cap.poll(0.1, wait=_take_all) == []
    assert cap.channels.events == [("wlan1", 6, 2437), ("wlan1", 1, 2412)]
    # Still only the original read and the receive socket. Nothing was set.
    assert gate.ops == [("read", "/sys/class/net/wlan1/type"), ("packet", "wlan1")]
    assert not hasattr(cap, "set_channel")
    assert not any("set" in name for name, *_rest in gate.ops)
    cap.close()
    assert gate.handle is not None and gate.handle.closed


def test_passive_refuses_to_change_a_managed_interface():
    gate = ScriptedGate([], typ="1")
    cap = PassiveCapture(gate)
    with pytest.raises(PassiveError):
        cap.add_wifi("wlan0")
    assert gate.ops == [("read", "/sys/class/net/wlan0/type")]

    class Missing(SystemGate):
        def read_text(self, path: str) -> str:
            raise FileNotFoundError(path)

        def open_packet(self, iface: str):
            raise AssertionError("packet socket opened")

    with pytest.raises(PassiveError):
        open_passive_wifi("wlan1", Missing())
    with pytest.raises(PassiveError):
        open_passive_wifi("not a name", ScriptedGate([]))


def test_gate_reads_only_type_and_address():
    gate = SystemGate()
    with pytest.raises(PassiveError):
        gate.read_text("/etc/passwd")
    with pytest.raises(PassiveError):
        gate.read_text("/sys/class/net/wlan1/flags")
    with pytest.raises(FileNotFoundError):
        gate.read_text("/sys/class/net/__no_such_sentinel_iface__/type")


def test_live_sources_do_not_name_radio_control():
    banned = (
        "nmcli", "iwconfig", "ip link", "SIOCSIFFLAGS", "IFF_PROMISC",
        "set_channel", "hciconfig", "bluetoothctl", "btmgmt", "subprocess",
        "os.system", "setsockopt", "ioctl",
    )
    for name in ("passive.py", "hci.py", "wifi.py"):
        text = (ROOT / "sentinel" / "sources" / name).read_text(encoding="utf-8")
        for word in banned:
            assert word not in text, f"{name} contains {word}"


def test_receive_handle_has_no_send_operation():
    public = {name for name in dir(ReadOnlyHandle) if not name.startswith("_")}
    assert public <= {"recv", "fileno", "settimeout", "close"}


def test_live_refuses_control_and_does_not_open_sockets(monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("socket opened")

    monkeypatch.setattr("sentinel.sources.passive.open_packet", boom)
    monkeypatch.setattr("sentinel.sources.passive.open_hci_monitor", boom)
    monkeypatch.delenv("SENTINEL_WIFI_IFACES", raising=False)
    monkeypatch.delenv("SENTINEL_BLE_DEV", raising=False)
    monkeypatch.delenv("SENTINEL_CONFIG", raising=False)
    assert main(["live", "--control-radios"]) == 2
    assert main(["live", "--passive"]) == 2


# --------------------------------------------------------------------------- #
# ntfy
# --------------------------------------------------------------------------- #

def _auth() -> Authorization:
    return Authorization("site procedure", "EXAMPLE", "operator", "", "", 0.0, 4e9)


def _capturing_opener():
    seen = []

    def opener(req, timeout=0):
        seen.append(req)

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        return Response()

    return seen, opener


def _cue_from(alert) -> Cue:
    return Cue(alert.track_id, alert.uas_id, alert.threat_score, list(alert.reasons),
               alert.position, alert.range_nm or -1.0, alert.bearing_deg or -1.0,
               alert.kind)


def test_ntfy_request_shape_and_token_not_in_body():
    seen, opener = _capturing_opener()
    eff = NtfyEffector("lab-topic", "http://127.0.0.1:9", token="lab-token-value")
    cue = Cue("t", "BAD\r\nX: injected", 90, ["inside the site"],
              {"latitude": 1.25, "longitude": -2.5}, 0.4, 12.0)
    result = eff.cue(cue, _auth(), opener=opener)
    assert result["sink"] == "ntfy"
    assert result["topic"] == "lab-topic"
    assert "lab-token-value" not in result
    req = seen[0]
    assert req.full_url == "http://127.0.0.1:9/lab-topic"
    assert req.get_method() == "POST"
    assert req.get_header("Authorization") == "Bearer lab-token-value"
    assert req.get_header("Priority") == "5"
    title = req.get_header("Title")
    assert "\n" not in title and "\r" not in title
    assert b"lab-token-value" not in req.data
    assert b"injected" in req.data
    assert b"position 1.25000, -2.50000" in req.data


def test_ntfy_requires_authorization_before_any_http():
    eff = NtfyEffector("lab-topic", "http://127.0.0.1:9")

    def opener(_req, timeout=0):
        raise AssertionError("http called")

    cue = Cue("t", "u", 80, ["r"], {"latitude": 0.1, "longitude": 0.1}, 0.2, 1.0)
    with pytest.raises(AuthorizationRequired):
        eff.cue(cue, None, opener=opener)


def test_ntfy_respects_grading_dedupe_and_allowlist():
    seen, opener = _capturing_opener()
    eff = NtfyEffector("lab-topic", "http://127.0.0.1:9")
    auth = _auth()
    tracker = Tracker([Fence("site", 0.0, 0.0, 1.5)], allowlist=["FRIEND0000000000001"])

    def feed(uas, lat, lon, now, height=150.0, operator=False):
        msgs = [decode_message(encode_basic_id(uas)),
                decode_message(encode_location(latitude=lat, longitude=lon,
                                               height_m=height, status=2))]
        if operator:
            msgs.append(decode_message(encode_system(
                operator_latitude=lat, operator_longitude=lon + 0.001)))
        tracker.ingest(msgs, now=now)
        for alert in tracker.sweep(now=now):
            eff.cue(_cue_from(alert), auth, opener=opener)

    feed("FRIEND0000000000001", 0.01, 0.0, 1000.0, operator=True)
    feed("FAR00000000000000001", 10.0, 10.0, 2000.0, height=20.0, operator=True)
    assert seen == []
    feed("NEAR0000000000000001", 0.01, 0.0, 3000.0)
    assert len(seen) == 1
    assert b"NEAR0000000000000001" in seen[0].data
    feed("NEAR0000000000000001", 0.011, 0.0, 3010.0)
    assert len(seen) == 1
    feed("NEAR0000000000000001", 0.012, 0.0, 3040.0)
    assert len(seen) == 2


def test_ntfy_settings_and_config_reject_secrets(monkeypatch, tmp_path):
    for key in ("SENTINEL_NTFY_TOPIC", "SENTINEL_NTFY_SERVER", "SENTINEL_NTFY_TOKEN"):
        monkeypatch.delenv(key, raising=False)
    with pytest.raises(ValueError):
        build("ntfy")
    assert build("ntfy:from-spec").topic == "from-spec"
    monkeypatch.setenv("SENTINEL_NTFY_TOPIC", "from-env")
    monkeypatch.setenv("SENTINEL_NTFY_SERVER", "http://127.0.0.1:9")
    eff = build("ntfy", {"ntfy": {"topic": "from-file", "server": "http://example.invalid"}})
    assert (eff.topic, eff.server) == ("from-env", "http://127.0.0.1:9")
    monkeypatch.delenv("SENTINEL_NTFY_TOPIC")
    monkeypatch.delenv("SENTINEL_NTFY_SERVER")
    eff = build("ntfy", {"ntfy": {"topic": "from-file", "server": "http://127.0.0.1:9"}})
    assert eff.topic == "from-file"
    with pytest.raises(ValueError):
        build("ntfy", {"ntfy": {"topic": "t", "token": "nope"}})
    path = tmp_path / "sentinel.json"
    path.write_text(json.dumps({"ntfy": {"topic": "t", "password": "nope"}}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(str(path))
    path.write_text(json.dumps({
        "lat": 0.0, "lon": 0.0, "wifi_ifaces": ["wlan1"],
        "ntfy": {"topic": "ok", "server": "https://ntfy.example"},
    }), encoding="utf-8")
    assert load_config(str(path))["ntfy"]["topic"] == "ok"
    assert build("http://127.0.0.1:9/hook").name == "webhook"


def test_replay_cli_notifies_intruder_and_stays_quiet_for_patrol(tmp_path, monkeypatch):
    seen = []

    def fake_urlopen(req, timeout=0):
        seen.append(req)

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        return Response()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    monkeypatch.setenv("SENTINEL_AUTHORITY", "site procedure")
    monkeypatch.setenv("SENTINEL_AGENCY", "EXAMPLE")
    monkeypatch.setenv("SENTINEL_OPERATOR", "operator")
    monkeypatch.setenv("SENTINEL_VALID_FROM", "0")
    monkeypatch.setenv("SENTINEL_VALID_TO", "4000000000")
    monkeypatch.setenv("SENTINEL_NTFY_TOPIC", "lab-topic")
    monkeypatch.setenv("SENTINEL_NTFY_SERVER", "http://127.0.0.1:9")
    monkeypatch.delenv("SENTINEL_NTFY_TOKEN", raising=False)

    intruder = tmp_path / "intruder.jsonl"
    sim.write_jsonl(str(intruder), sim.ScenarioConfig("intruder", steps=8))
    assert main(["replay", str(intruder), "--lat", "0", "--lon", "0", "--effector", "ntfy"]) == 0
    assert len(seen) == 1
    assert seen[0].full_url == "http://127.0.0.1:9/lab-topic"
    assert b"UNREGISTERED" in seen[0].data
    assert seen[0].get_header("Authorization") is None

    seen.clear()
    patrol = tmp_path / "patrol.jsonl"
    sim.write_jsonl(str(patrol), sim.ScenarioConfig("patrol", steps=10))
    assert main(["replay", str(patrol), "--lat", "0", "--lon", "0",
                 "--allow-id", "1596F3D2A1B4C8E0", "--effector", "ntfy"]) == 0
    assert seen == []


def test_operator_docs_use_seerdrone_and_neutral_examples():
    for name in ("README.md", "docs/PI-NODE.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "SeerDrone" in text
        assert "Seerdrone" not in text
        assert "Counter-UAS" not in text
        assert "Port Everglades" not in text
        assert "BSO" not in text
        assert "26.0922" not in text
        assert "-80.1167" not in text
