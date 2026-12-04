# sentinel — passive Remote ID detection, grading, and cueing

Part of **Seerdrone** ([seerdrone.com](https://seerdrone.com)) by Code 4 Vectors (C4V).

A working ASTM F3411 detector: decode, fuse, grade, cue. **No transmit path.** No
jammer, no control-link injection, no spoofing. `sentinel selftest` fails the build if
any of that ever appears in the tree.

Standard library only (plus pytest for the suite).

## Why it is built this way

Counter-UAS breaks into four acts, and they are not owned by the same people:

| Act | Who owns it | This repo |
|---|---|---|
| (A) detect / identify / track | anyone, passive, lawful | **this** |
| (B) warn the operator | detecting agency | cue output |
| (C) disrupt control | agency with statutory authority + training | **out of scope** |
| (D) seize control | agency with statutory authority + training | **out of scope** |

6 U.S.C. §124n(a)(1)-(b)(1) authorises (A)–(E) only for DHS/DOJ, and (a)(2) extends it to
state/local/Tribal/territorial law-enforcement and correctional agencies completing the
(d)(2) training. A detector that also transmits is not a detector — it is an unauthorised
emitter with a vendor's logo on it. So (C)/(D) live in the customer's accredited system,
reached through `effector.cue()`, and every cue carries the authority basis that justified
it.

## What it actually does

- **Decodes F3411 broadcast Remote ID** from the wire format, field by field, ported from
  the normative reference implementation (`opendroneid/opendroneid-core-c`). Verified by a
  differential test that compares every decoded field against the C library's own output.
- **Parses the Bluetooth transport**: AD structure `0x16`, service UUID `0xFFFA`,
  application code `0x0D`.
- **Fuses** Basic ID / Location / System / Operator ID / Self ID into one track per UAS ID,
  with staleness handling and pack ordering.
- **Grades threats** on five observable facts: inside the defended area, airborne, height
  above 400 ft AGL, no operator position broadcast, and no Basic ID type declared.
- **Detects anomalies**: the same UAS ID reported at two positions that cannot be reached at
  a physical speed inside the observation window (the teleport/spoof signature).
- **Separates known from unknown**: an allowlisted UAS ID broadcasting an operator position
  is logged, not alerted.
- **Extracts the operator position** when it is broadcast — the enforcement value in a
  Remote ID encounter is attribution, not the aircraft's own position.
- **Cues** a display, a JSONL file, or a webhook. Nothing else.

## Install and verify

```bash
cd sentinel
python3 -m sentinel.cli selftest        # 23 conformance + safety checks
python3 -m pytest tests -q              # 19 tests, incl. parity with the C library
```

Build the C reference harness for the parity test (optional but recommended):

```bash
git clone --depth 1 https://github.com/opendroneid/opendroneid-core-c /tmp/odid
clang -O2 -I/tmp/odid/libopendroneid /tmp/odid/libopendroneid/opendroneid.c \
      tools/odid_ref.c -o build/odid_ref -lm
```

## Run a demo with zero RF

Three deterministic scenarios, emitted as spec-valid message packs, wrapped in BLE
advertising structures, then read back through the *same* parser that will read real
captures:

```bash
python3 -m sentinel.cli sim intruder --out /tmp/i.jsonl --pipe
python3 -m sentinel.cli sim patrol   --out /tmp/p.jsonl --pipe --allow-id 1596F3D2A1B4C8E0
python3 -m sentinel.cli sim spoof    --steps 20 --out /tmp/s.jsonl --pipe
```

Real output from this build:

```
[19:36:44] APPROACH    score= 45 UNREGISTERED00000000 range=1.645 NM brg=1.5 |
           airborne; height 492 ft AGL above 400 ft; no operator position broadcast
[19:36:44] INTRUSION   score= 85 UNREGISTERED00000000 range=1.496 NM brg=0.0 |
           inside defended area (1.50 NM); airborne; height 492 ft AGL above 400 ft;
           no operator position broadcast; no Basic ID type declared
```

```
[19:36:44] OBSERVATION score= 45 1596F3D2A1B4C8E0 range=9.686 NM brg=222.0 |
           spoof indicator: same UAS ID reported 9.8 NM apart within 5s
```

The allowlisted patrol scenario produces `frames=40 alerts=0`. That silence is the
deliverable: a console that shouts at its own aircraft gets turned off.

## Decode real captures

Any tool that gives you bytes works — `btmon`, an HCI snoop, a Wi-Fi NAN extractor, a
commercial sniffer's JSONL export. Normalise to one record per frame:

```json
{"ts": 1763000000.0, "transport": "ble_adv", "address": "c4:41:1e:aa:bb:cc",
 "rssi": -61, "hex": "<full advertising payload>"}
```

```bash
python3 -m sentinel.cli replay capture.jsonl --lat 26.0922 --lon -80.1167 --radius-nm 1.5 \
        --allow-id 1596F3D2A1B4C8E0 --effector jsonl:cues.jsonl --summary
```

Cueing requires a recorded authority basis, so set it before any effector that is not
`null`:

```bash
export SENTINEL_AUTHORITY="6 U.S.C. 124n(a)(2); agency SOP 4.2"
export SENTINEL_AGENCY="BSO"; export SENTINEL_OPERATOR="<trained operator>"
export SENTINEL_VALID_FROM=$(date +%s); export SENTINEL_VALID_TO=$(( $(date +%s) + 28800 ))
```

## What is deliberately absent

- No RF transmit, no jamming, no GNSS spoofing, no MAVLink/DJI command injection, no deauth.
- No auto-response. Cues are advisory; a human decides.
- No claims about RF range. Sensitivity is a property of the receiver and antenna you
  deploy, and you measure it on your range — not in a README.

## Measured, not asserted

| Property | How it is verified |
|---|---|
| Wire format correctness | differential test vs. opendroneid-core-c, all fields |
| Scaling factors | `selftest`: 1e-7 deg lat/lon, 0.25 m/s, 0.5 m/s vertical, 0.5 m + 1000 m alt |
| Sentinel handling | zero position → no fix; 0xFFFF timestamp → `None` |
| Grading logic | 19 unit tests incl. dedupe window, stale tracks, allowlist suppression |
| No transmit path | grep-based gate in `selftest`, tokens assembled from fragments so the auditor cannot match itself |
| Simulator physics | test asserts the intruder scenario does not trip its own anomaly detector |

## Next adapters (not yet implemented)

1. Live BLE capture: `btmon` → HCI LE advertising reports → `sources/ble.py`.
2. Wi-Fi NAN/Beacon vendor-element extractor (the `0xFFFA`/`0x0D` element body is what
   `transport: odid_pack` already expects).
3. ADS-B fusion via `readsb` `aircraft.json` for manned traffic and the rare
   ADS-B-equipped UAS (`category == "B6"`).
4. Pd/Pfa measurement harness against a repeatable scenario matrix.
