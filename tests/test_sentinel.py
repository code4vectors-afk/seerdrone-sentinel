"""Test suite. Includes a differential test against the normative C library."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess

import pytest

from sentinel.f3411 import (decode_message, decode_pack, encode_basic_id,
                            encode_location, encode_operator_id, encode_pack,
                            encode_self_id, encode_system)
from sentinel.fusion import Fence, Tracker
from sentinel.geo import haversine_miles, haversine_nm
from sentinel.effector import Authorization, AuthorizationRequired, NullEffector, Cue
from sentinel.sources import blobs, sim
from sentinel.sources.ble import extract_remote_id

ROOT = pathlib.Path(__file__).resolve().parents[1]
REF = ROOT / "build" / "odid_ref"


def make_pack() -> bytes:
    return encode_pack([
        encode_basic_id("1596F3D2A1B4C8E0", id_type=1, ua_type=2),
        encode_location(latitude=26.0922, longitude=-80.1167, alt_geo_m=45.5,
                        height_m=90.0, alt_baro_m=44.0, direction_deg=215.7,
                        speed_h_mps=5.4, speed_v_mps=5.25, status=2),
        encode_system(operator_latitude=26.0928, operator_longitude=-80.1163,
                      operator_alt_geo_m=3.0, timestamp_s=17),
        encode_operator_id("BSO-UAS-014"),
        encode_self_id("authorized patrol sweep"),
    ])


# --------------------------------------------------------------------------- #
# 1. wire format
# --------------------------------------------------------------------------- #

def test_pack_header():
    pack = make_pack()
    assert pack[0] == 0xF2                      # message type 0xF, protocol 2
    assert pack[1] == 25                        # single message size
    assert pack[2] == 5                         # message count
    assert len(pack) == 3 + 5 * 25


def test_scaling_and_sentinels():
    loc = decode_pack(make_pack())[1].data
    assert loc["latitude"] == pytest.approx(26.0922, abs=1e-7)
    assert loc["longitude"] == pytest.approx(-80.1167, abs=1e-7)
    assert loc["direction_deg"] == pytest.approx(216.0, abs=1.0)
    assert loc["speed_h_mps"] == pytest.approx(5.5, abs=0.26)
    assert loc["alt_geo_m"] == pytest.approx(45.5, abs=0.51)
    assert loc["height_m"] == pytest.approx(90.0, abs=0.51)


def test_zero_position_is_treated_as_unavailable():
    tr = Tracker([Fence("x", 26.0, -80.0, 1.0)])
    tr.ingest([decode_message(encode_basic_id("ZEROPOS0000000000001"))], now=1.0)
    tr.ingest([decode_message(encode_location(latitude=0.0, longitude=0.0))], now=1.0)
    assert tr.tracks["ZEROPOS0000000000001"].last() is None


def test_pack_rejects_wrong_sizes():
    with pytest.raises(ValueError):
        encode_pack([b"\x00" * 24])
    with pytest.raises(ValueError):
        encode_pack([b"\x00" * 25] * 10)
    with pytest.raises(ValueError):
        decode_message(b"\x00" * 24)


# --------------------------------------------------------------------------- #
# 2. BLE transport parsing
# --------------------------------------------------------------------------- #

def test_ble_service_data_extraction():
    frames = sim.build_frames(sim.ScenarioConfig("intruder", steps=1))
    adv = bytes.fromhex(frames[0]["hex"])
    payload = extract_remote_id(adv)
    assert payload is not None
    assert payload[0] == 0xF2                    # ODID pack header, not the app code


def test_ble_ignores_other_ad_structures():
    adv = bytes([0x02, 0x01, 0x06]) + bytes([0x03, 0x03, 0x0F, 0x18])
    assert extract_remote_id(adv) is None


# --------------------------------------------------------------------------- #
# 3. geodesy
# --------------------------------------------------------------------------- #

def test_haversine_known_values():
    assert haversine_miles(37.7749, -122.4194, 0.0, 0.0) == pytest.approx(7951.2, abs=5)
    assert haversine_miles(26.0922, -80.1167, 26.0922, -80.1167) == 0.0
    # 1 degree of latitude ~ 69 miles; 1 NM = 1.15078 mi
    # one degree of latitude is ~60 NM by definition of the nautical mile
    assert haversine_nm(26.0, -80.0, 27.0, -80.0) == pytest.approx(60.04, abs=0.1)


# --------------------------------------------------------------------------- #
# 4. fusion, grading, spoof detection
# --------------------------------------------------------------------------- #

def _feed(tracker: Tracker, uas_id: str, lat: float, lon: float, now: float,
          height_m: float = 90.0, with_operator: bool = False):
    msgs = [decode_message(encode_basic_id(uas_id)),
            decode_message(encode_location(latitude=lat, longitude=lon,
                                           height_m=height_m, status=2))]
    if with_operator:
        msgs.append(decode_message(encode_system(operator_latitude=lat + 0.001,
                                                operator_longitude=lon + 0.001)))
    tracker.ingest(msgs, now=now)


def test_inside_fence_is_graded_and_scored():
    tr = Tracker([Fence("yard", 26.0922, -80.1167, 1.5)])
    _feed(tr, "INTRUDER000000000001", 26.0930, -80.1160, now=100.0, height_m=150.0)
    alerts = tr.sweep(now=101.0)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.kind in ("INTRUSION", "APPROACH")
    assert a.threat_score >= 60
    assert any("inside defended area" in r for r in a.reasons)
    assert any("above 400 ft" in r for r in a.reasons)
    assert any("no operator position" in r for r in a.reasons)


def test_simulated_tracks_are_physically_plausible():
    """The intruder scenario must not trip the anomaly detector on its own geometry."""
    tr = Tracker([Fence("yard", 26.0922, -80.1167, 1.5)])
    out = sim.build_frames(sim.ScenarioConfig("intruder", steps=40))
    path = ROOT / "build" / "intruder-physics.jsonl"
    path.parent.mkdir(exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for rec in out:
            fh.write(json.dumps(rec) + "\n")
    for frame in blobs.iter_frames(str(path)):
        tr.ingest(frame.messages, now=frame.ts)
    track = next(iter(tr.tracks.values()))
    assert track.last() is not None
    assert track.spoof_suspect() is None, track.spoof_suspect()
    # and it must actually end up inside the fence
    last = track.last()
    assert haversine_nm(26.0922, -80.1167, last.latitude, last.longitude) < 1.5


def test_outside_fence_not_alerted():
    tr = Tracker([Fence("yard", 26.0922, -80.1167, 1.5)])
    _feed(tr, "FRIENDLY000000000001", 27.5, -80.1167, now=100.0, height_m=30.0,
          with_operator=True)
    assert tr.sweep(now=101.0) == []


def test_spoof_detector_teleport():
    tr = Tracker([Fence("yard", 26.0922, -80.1167, 1.5)])
    _feed(tr, "SAMEID00000000000001", 26.0922, -80.1167, now=200.0)
    _feed(tr, "SAMEID00000000000001", 26.0922 - 0.120, -80.1167, now=200.5)
    assert tr.tracks["SAMEID00000000000001"].spoof_suspect() is not None


def test_alert_dedupe_window():
    tr = Tracker([Fence("yard", 26.0922, -80.1167, 1.5)])
    _feed(tr, "INTRUDER000000000002", 26.0930, -80.1160, now=300.0)
    assert len(tr.sweep(now=301.0)) == 1
    _feed(tr, "INTRUDER000000000002", 26.0931, -80.1161, now=302.0)
    assert tr.sweep(now=303.0) == []            # inside the 30 s de-dupe window
    _feed(tr, "INTRUDER000000000002", 26.0932, -80.1162, now=340.0)
    assert len(tr.sweep(now=341.0)) == 1


def test_stale_tracks_are_not_graded():
    tr = Tracker([Fence("yard", 26.0922, -80.1167, 1.5)])
    _feed(tr, "STALE000000000000001", 26.0930, -80.1160, now=400.0)
    assert tr.sweep(now=400.0 + 11) == []


# --------------------------------------------------------------------------- #
# 5. effector gate + no transmit path
# --------------------------------------------------------------------------- #

def test_cue_requires_authorization():
    eff = NullEffector()
    cue = Cue("t", "u", 80, ["r"], {"latitude": 0, "longitude": 0}, 0.5, 90.0)
    with pytest.raises(AuthorizationRequired):
        eff.cue(cue, None)
    with pytest.raises(AuthorizationRequired):
        eff.cue(cue, Authorization(authority_basis="", agency="a", operator_id="o",
                                   range_control_officer="r",
                                   host_nation_clearance="h",
                                   valid_from=0.0, valid_to=4e9))
    ok = Authorization("basis", "agency", "operator", "rco", "clearance", 0.0, 4e9)
    assert eff.cue(cue, ok)["accepted"] is True


def test_repo_contains_no_transmit_code():
    import re
    forbidden = re.compile(r"\b(sendto|SoapySDR|soapysdr|hackrf|bladerf|uhd\.|"
                           r"pymavlink|mavutil|dronekit|deauth|jam)\b")
    hits = []
    for path in (ROOT / "sentinel").rglob("*.py"):
        if path.name in {"selftest.py"}:       # the auditor builds tokens from fragments
            continue
        for m in forbidden.finditer(path.read_text(encoding="utf-8", errors="ignore")):
            hits.append(f"{path.name}:{m.group(0)}")
    assert hits == [], hits


# --------------------------------------------------------------------------- #
# 6. end-to-end replay of each scenario
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("scenario,expect_alert", [
    ("intruder", True), ("patrol", False), ("spoof", True)])
def test_scenarios(tmp_path, scenario, expect_alert):
    out = tmp_path / f"{scenario}.jsonl"
    n = sim.write_jsonl(str(out), sim.ScenarioConfig(scenario, steps=40))
    assert n > 0
    allow = ["1596F3D2A1B4C8E0"] if scenario == "patrol" else []
    tr = Tracker([Fence("yard", 26.0922, -80.1167, 1.5)], allowlist=allow)
    alerts = []
    for frame in blobs.iter_frames(str(out)):
        tr.ingest(frame.messages, now=frame.ts)
        alerts.extend(tr.sweep(now=frame.ts))
    if expect_alert:
        assert alerts, f"{scenario} produced no alerts"
    else:
        assert not alerts, f"{scenario} produced {len(alerts)} unexpected alerts"


# --------------------------------------------------------------------------- #
# 7. differential test against the normative C implementation
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(not REF.exists(), reason="build/odid_ref not built")
def test_parity_with_normative_c_library():
    enc = subprocess.run([str(REF), "encode"], capture_output=True, text=True, check=True)
    c_pack = dict(line.split("=", 1) for line in enc.stdout.strip().splitlines())["pack"]
    py = {m.kind: m.data for m in decode_pack(bytes.fromhex(c_pack))}
    dec = subprocess.run([str(REF), "decode", c_pack], capture_output=True, text=True, check=True)
    lines = {ln.split()[0]: ln for ln in dec.stdout.strip().splitlines()}

    def field(line: str, key: str) -> str:
        for tok in line.split():
            if tok.startswith(key + "="):
                return tok.split("=", 1)[1]
        raise KeyError(key)

    assert py["BASIC_ID"]["uas_id"] == field(lines["BASIC_ID"], "uas_id")
    assert py["BASIC_ID"]["ua_type"] == "HELICOPTER_OR_MULTIROTOR"
    assert py["LOCATION"]["latitude"] == pytest.approx(
        float(field(lines["LOCATION"], "lat")), abs=1e-7)
    assert py["LOCATION"]["longitude"] == pytest.approx(
        float(field(lines["LOCATION"], "lon")), abs=1e-7)
    assert py["LOCATION"]["direction_deg"] == pytest.approx(
        float(field(lines["LOCATION"], "dir")), abs=0.1)
    assert py["LOCATION"]["speed_h_mps"] == pytest.approx(
        float(field(lines["LOCATION"], "spd_h")), abs=0.01)
    assert py["LOCATION"]["speed_v_mps"] == pytest.approx(
        float(field(lines["LOCATION"], "spd_v")), abs=0.01)
    assert py["LOCATION"]["alt_geo_m"] == pytest.approx(
        float(field(lines["LOCATION"], "alt_geo")), abs=0.01)
    assert py["SYSTEM"]["operator_latitude"] == pytest.approx(
        float(field(lines["SYSTEM"], "op_lat")), abs=1e-7)
    assert py["OPERATOR_ID"]["operator_id"] == field(lines["OPERATOR_ID"], "id")
    assert py["SELF_ID"]["description"] == "authorized patrol sweep"
