"""Internal conformance and safety checks. `sentinel selftest` runs these."""
from __future__ import annotations

import math
import pathlib
import re

from .f3411 import (decode_message, decode_pack, encode_basic_id, encode_location,
                    encode_operator_id, encode_pack, encode_self_id, encode_system)
from .fusion import Fence, Tracker
from .geo import haversine_miles


def _approx(a: float, b: float, tol: float) -> bool:
    return abs(a - b) <= tol


def run(verbose: bool = True) -> int:
    checks: list[tuple[str, bool, str]] = []

    def chk(name: str, cond: bool, detail: str = "") -> None:
        checks.append((name, bool(cond), detail))

    # --- 1. round trip through the wire format -------------------------------
    packs = [encode_basic_id("1596F3D2A1B4C8E0"),
             encode_location(latitude=26.0922, longitude=-80.1167, alt_geo_m=45.5,
                             height_m=90.0, alt_baro_m=44.0, direction_deg=215.7,
                             speed_h_mps=5.4, speed_v_mps=5.25, status=2),
             encode_system(operator_latitude=26.0928, operator_longitude=-80.1163,
                           operator_alt_geo_m=3.0, timestamp_s=17),
             encode_operator_id("BSO-UAS-014"),
             encode_self_id("authorized patrol sweep")]
    decoded = decode_pack(encode_pack(packs))
    chk("pack holds 5 messages", len(decoded) == 5, str(len(decoded)))
    kinds = [m.kind for m in decoded]
    chk("message types in order", kinds == ["BASIC_ID", "LOCATION", "SYSTEM",
                                            "OPERATOR_ID", "SELF_ID"], str(kinds))
    loc = decoded[1].data
    chk("latitude round-trips to 1e-7", _approx(loc["latitude"], 26.0922, 1e-7),
        str(loc["latitude"]))
    chk("longitude round-trips to 1e-7", _approx(loc["longitude"], -80.1167, 1e-7),
        str(loc["longitude"]))
    chk("direction round-trips (EW bit)", _approx(loc["direction_deg"], 216.0, 1.0),
        str(loc["direction_deg"]))
    chk("horizontal speed 0.25 m/s quantisation", _approx(loc["speed_h_mps"], 5.5, 0.26),
        str(loc["speed_h_mps"]))
    chk("vertical speed 0.5 m/s quantisation", _approx(loc["speed_v_mps"], 5.5, 0.51),
        str(loc["speed_v_mps"]))
    chk("altitude 0.5 m quantisation + 1000 m offset", _approx(loc["alt_geo_m"], 45.5, 0.51),
        str(loc["alt_geo_m"]))
    chk("basic id uas_id", decoded[0].data["uas_id"] == "1596F3D2A1B4C8E0",
        decoded[0].data["uas_id"])
    chk("ua_type decodes to multirotor",
        decoded[0].data["ua_type"] == "HELICOPTER_OR_MULTIROTOR",
        decoded[0].data["ua_type"])
    chk("system operator latitude", _approx(decoded[2].data["operator_latitude"],
                                            26.0928, 1e-7),
        str(decoded[2].data["operator_latitude"]))
    chk("operator id string", decoded[3].data["operator_id"] == "BSO-UAS-014",
        decoded[3].data["operator_id"])
    chk("self id description", decoded[4].data["description"] == "authorized patrol sweep",
        decoded[4].data["description"])
    chk("protocol version is 2", all(m.proto_version == 2 for m in decoded), "")

    # --- 2. geodesy ---------------------------------------------------------
    sf_to_null = haversine_miles(37.7749, -122.4194, 0.0, 0.0)
    chk("haversine SF->(0,0) ~ 7951 mi", _approx(sf_to_null, 7951.2, 5.0),
        f"{sf_to_null:.1f} mi")
    same = haversine_miles(26.0922, -80.1167, 26.0922, -80.1167)
    chk("haversine zero for identical points", same == 0.0, str(same))

    # --- 3. fusion + grading ----------------------------------------------
    fence = Fence("test yard", 26.0922, -80.1167, 1.5)
    tr = Tracker([fence])
    inside = [decode_message(encode_basic_id("INSIDE00000000000001")),
              decode_message(encode_location(latitude=26.0930, longitude=-80.1160,
                                             height_m=150.0, status=2,
                                             speed_h_mps=12.0))]
    outside = [decode_message(encode_basic_id("OUTSIDE0000000000001")),
               decode_message(encode_location(latitude=27.5, longitude=-80.1167,
                                              height_m=30.0, status=2))]
    tr.ingest(inside, now=1000.0)
    tr.ingest(outside, now=1000.5)
    alerts = tr.sweep(now=1001.0)
    by_id = {a.uas_id: a for a in alerts}
    chk("intruder inside fence graded", "INSIDE00000000000001" in by_id, str(list(by_id)))
    chk("high AGL adds to score",
        by_id.get("INSIDE00000000000001", None) is not None
        and any("above 400 ft" in r for r in by_id["INSIDE00000000000001"].reasons), "")
    chk("distant track not flagged", "OUTSIDE0000000000001" not in by_id, str(list(by_id)))

    # --- 4. spoof detector --------------------------------------------------
    tr2 = Tracker([fence])
    for lat in (26.0922, 26.0922 - 0.120):
        tr2.ingest([decode_message(encode_basic_id("SAMEID00000000000001")),
                    decode_message(encode_location(latitude=lat, longitude=-80.1167,
                                                   height_m=100.0, status=2))],
                   now=2000.0)
    t = tr2.tracks["SAMEID00000000000001"]
    chk("spoof/anomaly detector fires on teleport", t.spoof_suspect() is not None,
        str(t.spoof_suspect()))

    # --- 5. effector gate ---------------------------------------------------
    from .effector import Authorization, AuthorizationRequired, NullEffector, Cue
    eff = NullEffector()
    cue = Cue("x", "x", 90, ["test"], {"latitude": 0.0, "longitude": 0.0}, 0.1, 10.0)
    raised = False
    try:
        eff.cue(cue, None)                 # no authorization recorded
    except AuthorizationRequired:
        raised = True
    chk("cue without authorization is refused", raised, "")
    good = Authorization(authority_basis="unit test", agency="unit test",
                         operator_id="tester", range_control_officer="rco",
                         host_nation_clearance="n/a",
                         valid_from=0.0, valid_to=4e9)
    chk("cue with authorization is queued", eff.cue(cue, good)["accepted"] is True, "")

    # --- 6. no transmit path exists ----------------------------------------
    root = pathlib.Path(__file__).parent
    # Tokens are assembled from fragments so this auditor never matches its own
    # source text (a scanner that cannot pass its own scan is a bad scanner).
    fragments = [("send", "to"), ("socket", ".", "socket"), ("soapy", "sdr"),
                 ("uhd", "."), ("us", "rp"), ("hack", "rf"), ("blade", "rf"),
                 ("pluto", "sdr"), ("iio", "_"), ("osmo", "com"), ("srs", "ran"),
                 ("j", "am"), ("de", "auth"), ("inject", "_", "packet"),
                 ("mav", "util"), ("py", "mavlink"), ("drone", "kit")]
    forbidden = re.compile(r"\b(" + "|".join(re.escape("".join(f)) for f in fragments)
                           + r")\b", re.IGNORECASE)
    hits = []
    # passive.py is the receive-only socket owner. A socket constructor there
    # is expected; a send call is not. The constructor token is built here so
    # this file does not contain the contiguous text the scan looks for.
    recv_only = "passive.py"
    recv_ctor = "socket" + "." + "socket"
    send_marks = (
        "".join((".", "send", "(")),
        "".join((".", "send", "all", "(")),
        "".join((".", "send", "to", "(")),
        "".join((".", "send", "msg", "(")),
        "".join((".", "send", "file", "(")),
    )
    for path in root.rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        for m in forbidden.finditer(text):
            token = m.group(0)
            if path.name == recv_only and token.lower() == recv_ctor:
                continue
            hits.append(f"{path.name}:{token}")
        for mark in send_marks:
            if mark in text:
                hits.append(f"{path.name}:{mark}")
    chk("no transmit / jamming / MAVLink-injection code present", not hits, str(hits[:5]))

    from .sources.passive import ReadOnlyHandle
    public = {name for name in dir(ReadOnlyHandle) if not name.startswith("_")}
    chk("receive handle exposes recv only",
        public <= {"recv", "fileno", "settimeout", "close"},
        str(sorted(public)))

    ok = all(c[1] for c in checks)
    if verbose:
        for name, passed, detail in checks:
            mark = "PASS" if passed else "FAIL"
            extra = f"  [{detail}]" if detail and not passed else ""
            print(f"[{mark}] {name}{extra}")
        print(f"\n{sum(1 for c in checks if c[1])}/{len(checks)} checks passed")
    return 0 if ok else 1
