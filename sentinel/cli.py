"""Command line: sentinel {decode,sim,replay,selftest}."""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import sys

from . import __version__
from .effector import Authorization, Cue, build as build_effector
from .f3411 import decode_pack, decode_message
from .fusion import Fence, Tracker
from .sources import blobs, sim


def _ts(epoch: float) -> str:
    return _dt.datetime.fromtimestamp(epoch).strftime("%H:%M:%S")


def _fence_from_args(args) -> Fence:
    return Fence(name=args.fence_name, latitude=args.lat, longitude=args.lon,
                 radius_nm=args.radius_nm)


def cmd_decode(args) -> int:
    blob = bytes.fromhex(args.hex)
    for m in decode_pack(blob):
        print(json.dumps(m.to_dict(), indent=2))
    return 0


def _tracker_from_args(args) -> Tracker:
    return Tracker([_fence_from_args(args)], allowlist=args.allow_id)


def _run_pipeline(records, args, tracker: Tracker, effector) -> tuple[int, int]:
    """Feed frames through the tracker; print graded alerts as JSON lines."""
    auth = Authorization.from_env()
    alerts = 0
    frames = 0
    for rec in records:
        frames += 1
        now = rec.ts if rec.ts else None
        tracker.ingest(rec.messages, now=now)
        for a in tracker.sweep(now=now):
            alerts += 1
            print(f"[{_ts(a.at)}] {a.kind:<11} score={a.threat_score:>3} "
                  f"{a.uas_id:<22} range={a.range_nm} NM brg={a.bearing_deg} "
                  f"| {'; '.join(a.reasons)}")
            if args.effector:
                cue = Cue(track_id=a.track_id, uas_id=a.uas_id,
                          threat_score=a.threat_score, reasons=a.reasons,
                          position=a.position, range_nm=a.range_nm or -1.0,
                          bearing_deg=a.bearing_deg or -1.0)
                try:
                    effector.cue(cue, auth)
                except Exception as exc:      # noqa: BLE001 - surfaced to operator
                    print(f"    cue rejected: {exc}", file=sys.stderr)
    if args.summary:
        print("\n-- track summary --")
        for row in tracker.summary():
            print(json.dumps(row))
    print(f"\nframes={frames} alerts={alerts} tracks={len(tracker.tracks)}")
    return frames, alerts


def cmd_sim(args) -> int:
    cfg = sim.ScenarioConfig(name=args.scenario, seed=args.seed,
                             steps=args.steps, step_seconds=args.step)
    if args.out:
        n = sim.write_jsonl(args.out, cfg)
        print(f"wrote {n} frames to {args.out} (no RF emitted)")
        if not args.pipe:
            return 0
    tracker = _tracker_from_args(args)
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


def cmd_selftest(args) -> int:
    from . import selftest as st
    return st.run(verbose=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    p.add_argument("--version", action="version", version=f"sentinel {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--lat", type=float, default=26.0922,
                        help="defended point latitude (default Port Everglades)")
    common.add_argument("--lon", type=float, default=-80.1167)
    common.add_argument("--radius-nm", type=float, default=1.5)
    common.add_argument("--fence-name", default="defended area")
    common.add_argument("--effector", default="",
                        help="'' | jsonl:PATH | http(s)://...  (no RF sink exists)")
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

    t = sub.add_parser("selftest", help="run internal conformance + safety checks")
    t.set_defaults(func=cmd_selftest)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
