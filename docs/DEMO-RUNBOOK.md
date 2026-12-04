# Demo runbook — what to show, in what order

Objective: prove detection, classification, and attribution on a repeatable bench, with
every number reproducible and no RF emitted. Ten minutes.

## 0. Prove the build is honest (60 s)

```bash
python3 -m sentinel.cli selftest
python3 -m pytest tests -q
```

Say out loud: *"the last check fails the build if anyone adds a transmit path."* That is the
sentence that separates this from the two scripts in circulation.

## 1. Prove the decoder is correct, not merely plausible (90 s)

```bash
./build/odid_ref encode            # normative C library emits a pack
python3 -m sentinel.cli decode <pack hex>
./build/odid_ref decode <pack hex> # same fields, from Intel's reference implementation
```

This is the answer to "how do we know your decoder is right?" — you compare it to the
implementation the standard was written against.

## 2. Show the threat grading (2 min)

```bash
python3 -m sentinel.cli sim intruder --out /tmp/i.jsonl --pipe
```

Narrate the score: airborne +10, 492 ft AGL +15, no operator position +10, no Basic ID type
+10, inside the fence +40. Crossing the fence promotes APPROACH → INTRUSION. Every point is
traceable to an observable field, so the score is defensible in a report.

## 3. Show the false-alarm control (60 s)

```bash
python3 -m sentinel.cli sim patrol --out /tmp/p.jsonl --pipe --allow-id 1596F3D2A1B4C8E0
```

`alerts=0`. A detector that alarms on the customer's own aircraft never survives the pilot
program.

## 4. Show the spoof signature (60 s)

```bash
python3 -m sentinel.cli sim spoof --steps 20 --out /tmp/s.jsonl --pipe
```

Same UAS ID, two positions 9.8 NM apart inside 5 s: physically impossible. Remote ID
broadcast is unauthenticated, so this is the detector that tells the operator the picture
itself may be under attack.

## 5. Show attribution (60 s)

```bash
python3 -m sentinel.cli replay /tmp/i.jsonl --summary
```

The `operator` field is the deliverable for an enforcement agency: who was flying, not just
what was flying.

## 6. Close on the boundary that keeps the contract lawful (90 s)

- Acts A and B (detect, warn) are ours. Acts C and D (disrupt, seize) belong to the agency,
  and 6 U.S.C. §124n(a)(2) requires (d)(2) training before anyone touches them.
- The cue is the integration point. Their accredited system consumes it; nothing here keys a
  transmitter.
- For any non-US test location, the file that matters before the demo is the host-nation
  spectrum authorisation and the export-control determination, not the code.

## Numbers to have ready when asked

| Question | Answer |
|---|---|
| Decoder conformance | field-for-field parity with opendroneid-core-c |
| False positive rate | allowlisted aircraft: 0 alerts in the control scenario |
| Detection latency | alert on first frame that carries position + classification |
| Transport coverage | Bluetooth 4 legacy advertising now; Wi-Fi NAN/Beacon next |
| Transmit capability | none, by construction, gated by test |
