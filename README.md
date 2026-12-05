# SeerDrone — passive Remote ID airspace awareness

Part of **SeerDrone** ([seerdrone.com](https://seerdrone.com)) by Code 4 Vectors (C4V).
The Python package and the command are `sentinel`.

A receive-only ASTM F3411 detector: decode, fuse, grade, and notify a person.
There is no transmit path. `sentinel selftest` fails the build if one appears.

Standard library only (plus pytest for the suite). No extra runtime dependency.

## Why it is built this way

SeerDrone builds a passive picture of broadcast Remote ID so an operator can
see who is in the air nearby and decide what to do. It does not transmit, it
does not steer radios out from under another program, and it does not act on
a track by itself. A cue — a console line, a JSONL record, or a phone
notification — is advisory.

The useful part of a Remote ID encounter is attribution: the operator
position, when the aircraft broadcasts one, plus a grade computed only from
fields that were actually received.

## What it actually does

- **Decodes F3411 broadcast Remote ID** from the wire format, field by field, ported from
  the normative reference implementation (`opendroneid/opendroneid-core-c`). Verified by a
  differential test that compares every decoded field against the C library's own output.
- **Parses the Bluetooth transport**: AD structure `0x16`, service UUID `0xFFFA`,
  application code `0x0D`. Live capture reads an HCI monitor socket (the same tap `btmon`
  uses) and does not enable scanning.
- **Parses the Wi-Fi transport**: beacon and probe-response vendor elements (ASTM OUI
  `FA:0B:BC`, type `0x0D`) and NAN public action frames, from interfaces that are already
  in monitor mode. Passive mode logs the observed channel and does not set it.
- **Fuses** Basic ID / Location / System / Operator ID / Self ID into one track per UAS ID,
  with staleness handling and pack ordering.
- **Grades** on five observable facts: inside the watched area, airborne, height
  above 400 ft AGL, no operator position broadcast, and no Basic ID type declared.
- **Detects anomalies**: the same UAS ID reported at two positions that cannot be reached at
  a physical speed inside the observation window (the teleport/spoof signature).
- **Separates known from unknown**: an allowlisted UAS ID broadcasting an operator position
  is logged, not alerted.
- **Extracts the operator position** when it is broadcast.
- **Cues** a display, a JSONL file, a webhook, or an ntfy topic. Nothing else.

## Install and verify

From the repository root:

```bash
python3 -m sentinel.cli selftest        # 24 conformance + safety checks
python3 -m pytest tests -q              # 46 tests; C parity skips until build/odid_ref exists
```

Build the C reference harness for the parity test (optional but recommended):

```bash
git clone --depth 1 https://github.com/opendroneid/opendroneid-core-c /tmp/odid
clang -O2 -I/tmp/odid/libopendroneid /tmp/odid/libopendroneid/opendroneid.c \
      tools/odid_ref.c -o build/odid_ref -lm
```

## Run a demo with zero RF

Three deterministic scenarios, emitted as spec-valid message packs, wrapped in BLE
advertising structures, then read back through the same parser that reads real
captures. The default site is latitude 0, longitude 0 — a placeholder, not a place.
Pass `--lat` and `--lon` for a real sensor.

```bash
python3 -m sentinel.cli sim intruder --out /tmp/i.jsonl --pipe
python3 -m sentinel.cli sim patrol   --out /tmp/p.jsonl --pipe --allow-id 1596F3D2A1B4C8E0
python3 -m sentinel.cli sim spoof    --steps 20 --out /tmp/s.jsonl --pipe
```

Real output from this build (intruder, then the patrol summary):

```
[19:14:30] APPROACH    score= 45 UNREGISTERED00000000   range=1.646 NM brg=1.7 |
           airborne; height 492 ft AGL above 400 ft; no operator position broadcast;
           no Basic ID type declared
[19:14:30] INTRUSION   score= 85 UNREGISTERED00000000   range=1.496 NM brg=0.1 |
           inside defended area 'site' (1.50 NM); airborne; height 492 ft AGL above 400 ft;
           no operator position broadcast; no Basic ID type declared

frames=40 alerts=2 tracks=1
```

The allowlisted patrol scenario produces `frames=40 alerts=0`. That silence is the
deliverable: a console that shouts at its own aircraft gets turned off.

## Decode and replay captures

Any recording that yields bytes works — an HCI monitor record, a radiotap frame, or a
normalized advertising payload. One JSON object per frame:

```json
{"ts": 1763000000.0, "transport": "ble_adv", "address": "c4:41:1e:aa:bb:cc",
 "rssi": -61, "hex": "<full advertising payload>"}
{"ts": 1763000000.0, "transport": "hci_mon", "hex": "<HCI monitor record>"}
{"ts": 1763000000.0, "transport": "wifi", "hex": "<radiotap + 802.11 frame>"}
```

`hci_mon` and `wifi` are parsed by the live adapters. `ble_adv` is the advertising
payload those adapters extract.

```bash
python3 -m sentinel.cli replay capture.jsonl --lat 0.0 --lon 0.0 --radius-nm 1.5 \
        --allow-id 1596F3D2A1B4C8E0 --effector jsonl:cues.jsonl --summary
```

Cueing requires a recorded authority basis. Set it before any effector that is not
`null`. The names below are placeholders:

```bash
export SENTINEL_AUTHORITY="site procedure"
export SENTINEL_AGENCY="EXAMPLE"
export SENTINEL_OPERATOR="operator"
export SENTINEL_VALID_FROM=$(date +%s)
export SENTINEL_VALID_TO=$(( $(date +%s) + 28800 ))
```

Phone notifications use the same gate. Topic and server come from the environment
or a JSON config. A token is environment only and is not committed:

```bash
export SENTINEL_NTFY_SERVER="https://ntfy.sh"
export SENTINEL_NTFY_TOPIC="replace-with-unguessable-topic"
# export SENTINEL_NTFY_TOKEN=...   # on the machine, never in git
python3 -m sentinel.cli replay capture.jsonl --lat 0.0 --lon 0.0 --effector ntfy
```

An allowlisted aircraft, a low score, and a repeat inside 30 seconds do not post.

## Live on a sensor node

`live` reads monitor-mode Wi-Fi interfaces and an HCI monitor feed. It does not
set the channel, the mode, or NetworkManager state. `--control-radios` is refused.
How to run that beside another feeder on pev-01, how to check the other feeder
was left alone, and how to take the radios over later, is `docs/PI-NODE.md`.
The unit file is `deploy/sentinel.service`.

```bash
python3 -m sentinel.cli live --passive --wifi wlan1 --ble hci0 \
        --lat 0.0 --lon 0.0 --effector ntfy
```

Replace `wlan1` with an interface that is already in monitor mode. If it is not,
the command exits and leaves the interface as it found it.

## What is deliberately absent

- No RF transmit, no GNSS spoofing, no command injection.
- No auto-response. Cues are advisory; a human decides.
- No channel changes, no monitor-mode changes, and no Bluetooth scan enable in this build.
- No claims about RF range. Sensitivity is a property of the receiver and antenna you
  deploy, and you measure it on your range — not in a README.

## Measured, not asserted

| Property | How it is verified |
|---|---|
| Wire format correctness | differential test vs. opendroneid-core-c, all fields |
| Scaling factors | `selftest`: 1e-7 deg lat/lon, 0.25 m/s, 0.5 m/s vertical, 0.5 m + 1000 m alt |
| Sentinel handling | zero position → no fix; 0xFFFF timestamp → `None` |
| Grading logic | unit tests incl. dedupe window, stale tracks, allowlist suppression |
| No transmit path | grep-based gate in `selftest`, plus a check that the receive handle has no send operation |
| Passive capture | tests: no interface or channel change, managed interfaces refused, recorded frames replayed through the live parsers |
| Phone notification | ntfy POST against a mocked endpoint; allowlisted and duplicate traffic sends nothing |
| Simulator physics | test asserts the intruder scenario does not trip its own anomaly detector |

## Next adapters

1. Live BLE capture — HCI monitor socket into `sources/ble.py`. Done. See `docs/PI-NODE.md` for what the tap cannot see.
2. Wi-Fi beacon and NAN vendor elements from interfaces already in monitor mode. Done. Passive mode does not retune.
3. ADS-B fusion via `readsb` `aircraft.json` for manned traffic and the rare
   ADS-B-equipped UAS (`category == "B6"`).
4. Pd/Pfa measurement harness against a repeatable scenario matrix.
