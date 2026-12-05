"""Command line for SeerDrone: sentinel {decode,sim,replay,live,selftest}.

The package and the command stay named sentinel. ``live`` is receive-only:
it reads monitor-mode Wi-Fi interfaces and an HCI monitor feed, and it
refuses ``--control-radios``.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import logging
import os
import sys

from . import __version__
from .effector import Authorization, Cue, build as build_effector
from .f3411 import decode_pack
from .fusion import Fence, Tracker
from .sources import blobs, sim

CONTROL_REFUSED = (
    "refusing --control-radios: this build is receive-only and will not change "
    "channel, monitor mode, interface flags, or NetworkManager state. "
    "See docs/PI-NODE.md for the later handover, after the other feeder is stopped."
)


def _ts(epoch: float) -> str:
    return _dt.datetime.fromtimestamp(epoch).strftime("%H:%M:%S")


def _fence_from_args(args) -> Fence:
    """Site for sim and replay. Defaults are a placeholder, not a real place."""
    return Fence(
        name=args.fence_name or "site",
        latitude=0.0 if args.lat is None else args.lat,
        longitude=0.0 if args.lon is None else args.lon,
        radius_nm=1.5 if args.radius_nm is None else args.radius_nm,
    )


def cmd_decode(args) -> int:
    blob = bytes.fromhex(args.hex)
    for m in decode_pack(blob):
        print(json.dumps(m.to_dict(), indent=2))
    return 0


def _tracker_from_args(args) -> Tracker:
    return Tracker([_fence_from_args(args)], allowlist=args.allow_id)


def _public_error(exc: BaseException) -> str:
    text = f"{type(exc).__name__}: {exc}"
    secret = os.environ.get("SENTINEL_NTFY_TOKEN") or ""
    if secret:
        text = text.replace(secret, "[redacted]")
    return text


def _emit(frame, tracker: Tracker, effector, auth: Authorization) -> int:
    now = frame.ts if frame.ts else None
    tracker.ingest(frame.messages, now=now)
    alerts = 0
    for a in tracker.sweep(now=now):
        alerts += 1
        print(f"[{_ts(a.at)}] {a.kind:<11} score={a.threat_score:>3} "
              f"{a.uas_id:<22} range={a.range_nm} NM brg={a.bearing_deg} "
              f"| {'; '.join(a.reasons)}")
        if effector:
            cue = Cue(track_id=a.track_id, uas_id=a.uas_id,
                      threat_score=a.threat_score, reasons=a.reasons,
                      position=a.position, range_nm=a.range_nm or -1.0,
                      bearing_deg=a.bearing_deg or -1.0, kind=a.kind)
            try:
                effector.cue(cue, auth)
            except Exception as exc:      # noqa: BLE001 - surfaced to operator
                print(f"    cue rejected: {_public_error(exc)}", file=sys.stderr)
    return alerts


def _run_pipeline(records, args, tracker: Tracker, effector) -> tuple[int, int]:
    """Feed frames through the tracker; print graded alerts as JSON lines."""
    auth = Authorization.from_env()
    alerts = 0
    frames = 0
    for rec in records:
        frames += 1
        alerts += _emit(rec, tracker, effector, auth)
    if args.summary:
        print("\n-- track summary --")
        for row in tracker.summary():
            print(json.dumps(row))
    print(f"\nframes={frames} alerts={alerts} tracks={len(tracker.tracks)}")
    return frames, alerts


def cmd_sim(args) -> int:
    fence = _fence_from_args(args)
    cfg = sim.ScenarioConfig(name=args.scenario, seed=args.seed,
                             steps=args.steps, step_seconds=args.step,
                             base_lat=fence.latitude, base_lon=fence.longitude)
    if args.out:
        n = sim.write_jsonl(args.out, cfg)
        print(f"wrote {n} frames to {args.out} (no RF emitted)")
        if not args.pipe:
            return 0
    tracker = Tracker([fence], allowlist=args.allow_id)
    effector = build_effector(args.effector) if args.effector else None
    _run_pipeline(blobs.iter_frames(args.out), args, tracker, effector)
    return 0


def cmd_replay(args) -> int:
    if not os.path.exists(args.file):
        print(f"no such capture file: {args.file}", file=sys.stderr)
        return 2
    tracker = _tracker_from_args(args)
    effector = build_effector(args.effector) if args.effector else None
    _run_pipeline(blobs.iter_frames(args.file), args, tracker, effector)
    return 0


def _csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [part for part in value.replace(",", " ").split() if part]


def _first_float(flag, env_name: str, cfg: dict, key: str, default: float) -> float:
    if flag is not None:
        return float(flag)
    if os.environ.get(env_name):
        return float(os.environ[env_name])
    if key in cfg and cfg[key] is not None:
        return float(cfg[key])
    return default


def _load_live_config(args) -> dict:
    from .config import load_config
    path = args.config or os.environ.get("SENTINEL_CONFIG") or ""
    return load_config(path or None)


def cmd_live(args) -> int:
    if args.control_radios:
        print(CONTROL_REFUSED, file=sys.stderr)
        return 2
    try:
        cfg = _load_live_config(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"config: {exc}", file=sys.stderr)
        return 2

    wifi = list(args.wifi or []) or _csv(os.environ.get("SENTINEL_WIFI_IFACES"))
    if not wifi:
        wifi = [str(item) for item in (cfg.get("wifi_ifaces") or [])]
    ble = args.ble
    if ble is None:
        ble = os.environ.get("SENTINEL_BLE_DEV") or cfg.get("ble_dev") or ""
    ble = str(ble or "")
    if not wifi and not ble:
        print("passive live needs --wifi and/or --ble "
              "(or SENTINEL_WIFI_IFACES / SENTINEL_BLE_DEV)", file=sys.stderr)
        return 2

    lat = _first_float(args.lat, "SENTINEL_LAT", cfg, "lat", 0.0)
    lon = _first_float(args.lon, "SENTINEL_LON", cfg, "lon", 0.0)
    radius = _first_float(args.radius_nm, "SENTINEL_RADIUS_NM", cfg, "radius_nm", 1.5)
    name = args.fence_name or os.environ.get("SENTINEL_FENCE_NAME") or cfg.get("fence_name") or "site"
    allow = list(args.allow_id or [])
    allow += _csv(os.environ.get("SENTINEL_ALLOW_IDS"))
    allow += [str(item) for item in (cfg.get("allow_ids") or [])]
    spec = args.effector or os.environ.get("SENTINEL_EFFECTOR") or cfg.get("effector") or ""

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s",
                        stream=sys.stderr)
    if lat == 0.0 and lon == 0.0:
        logging.warning("site is 0,0; set the sensor latitude and longitude before trusting ranges")
    try:
        effector = build_effector(spec, cfg) if spec else None
    except ValueError as exc:
        print(f"effector: {exc}", file=sys.stderr)
        return 2
    fence = Fence(name=str(name), latitude=lat, longitude=lon, radius_nm=radius)
    tracker: Tracker | None = Tracker([fence], allowlist=allow)
    auth = Authorization.from_env()

    from .sources.passive import PassiveCapture, PassiveError
    cap = PassiveCapture()
    frames = 0
    alerts = 0
    try:
        for iface in wifi:
            try:
                cap.add_wifi(iface)
            except (PassiveError, OSError) as exc:
                print(f"wifi {iface}: {exc}", file=sys.stderr)
        if ble:
            try:
                cap.add_ble(ble)
            except (PassiveError, OSError) as exc:
                print(f"ble {ble}: {exc}", file=sys.stderr)
        if not cap.sources:
            print("no passive sources opened", file=sys.stderr)
            return 1
        logging.info("passive receive-only capture started (wifi=%s ble=%s)",
                     ",".join(wifi) or "-", ble or "-")
        while True:
            for frame in cap.poll(1.0):
                frames += 1
                alerts += _emit(frame, tracker, effector, auth)
    except KeyboardInterrupt:
        if args.summary and tracker is not None:
            print("\n-- track summary --")
            for row in tracker.summary():
                print(json.dumps(row))
        tracks = len(tracker.tracks) if tracker is not None else 0
        print(f"\nframes={frames} alerts={alerts} tracks={tracks}")
        return 0
    except OSError as exc:
        print(f"capture: {exc}", file=sys.stderr)
        return 1
    finally:
        cap.close()


def cmd_selftest(args) -> int:
    from . import selftest as st
    return st.run(verbose=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    p.add_argument("--version", action="version", version=f"sentinel {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--lat", type=float, default=None,
                        help="sensor site latitude (default 0; not a real place)")
    common.add_argument("--lon", type=float, default=None,
                        help="sensor site longitude (default 0; not a real place)")
    common.add_argument("--radius-nm", type=float, default=None,
                        help="site radius in nautical miles (default 1.5)")
    common.add_argument("--fence-name", default=None,
                        help="name used in alert text (default site)")
    common.add_argument("--effector", default="",
                        help="'' | jsonl:PATH | http(s)://... | ntfy | ntfy:TOPIC")
    common.add_argument("--summary", action="store_true")
    common.add_argument("--allow-id", action="append", default=[],
                        metavar="UAS_ID",
                        help="authorised UAS ID (repeatable); logged, never alerted")

    d = sub.add_parser("decode", help="decode a hex ODID message or pack to JSON")
    d.add_argument("hex")
    d.set_defaults(func=cmd_decode)

    s = sub.add_parser("sim", parents=[common], help="run a synthetic scenario (no RF)")
    s.add_argument("scenario", choices=["patrol", "intruder", "spoof"])
    s.add_argument("--steps", type=int, default=40)
    s.add_argument("--step", type=float, default=0.5, help="seconds between frames")
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--out", default="sim-capture.jsonl")
    s.add_argument("--pipe", action="store_true", help="write then immediately replay")
    s.set_defaults(func=cmd_sim)

    r = sub.add_parser("replay", parents=[common], help="replay a capture file")
    r.add_argument("file")
    r.set_defaults(func=cmd_replay)

    live = sub.add_parser("live", parents=[common],
                          help="receive-only capture (monitor Wi-Fi and HCI monitor)")
    live.add_argument("--passive", action="store_true",
                      help="receive only; this is the only mode and it is the default")
    live.add_argument("--control-radios", action="store_true",
                      help="refused: do not change channel, mode, or interface state")
    live.add_argument("--wifi", action="append", default=None, metavar="IFACE",
                      help="monitor-mode interface to read (repeatable)")
    live.add_argument("--ble", default=None, metavar="HCI",
                      help="HCI device to watch, e.g. hci0; does not enable scanning")
    live.add_argument("--config", default=None,
                      help="JSON config path (no secrets; token stays in the environment)")
    live.set_defaults(func=cmd_live)

    t = sub.add_parser("selftest", help="run internal conformance + safety checks")
    t.set_defaults(func=cmd_selftest)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
