# SeerDrone on pev-01

Passive Remote ID capture on a Raspberry Pi that already runs another Remote ID
feeder. SeerDrone reads frames the kernel is already delivering. It does not
configure the radios, and it does not read the other program.

The package and the command stay `sentinel`. The product name is SeerDrone.

## Goal

Give the owner a live sensor on pev-01: decode broadcast Remote ID from the
Wi-Fi and Bluetooth adapters already on the board, grade it the same way the
bench simulator does, and push the alerts that survive grading to a phone.
The other feeder keeps running and keeps owning the radio configuration.

## Approach

Two receive paths, both passive:

1. **Wi-Fi.** For each interface that is already in monitor mode, open an
   `AF_PACKET` socket and read. Beacon and probe-response vendor elements
   (ASTM OUI `FA:0B:BC`, type `0x0D`) and NAN public action frames (Wi-Fi
   Alliance OUI `50:6F:9A`, type `0x13`, service `org.opendroneid.remoteid`)
   are parsed in process. The channel is logged from the radiotap header of
   frames that actually arrived.
2. **Bluetooth.** Open the HCI monitor socket, the same kernel tap `btmon`
   uses. Parse LE Advertising Reports and LE Extended Advertising Reports
   into the existing BLE Remote ID decoder. Do not send an HCI command, so
   a scan that is already running is left alone and a scan that is not
   running is not started.

Alerts go out only after the existing tracker has graded, de-duplicated, and
applied the allowlist. The phone path is an ntfy topic. A systemd unit runs
the same `live` command.

There is no new dependency. Sockets, HTTP, and JSON are the standard library.
pytest is only for the suite.

## Constraints

- Receive only. There is no transmit path. `sentinel selftest` fails the
  build if one appears, including a send call on the capture sockets.
- Do not change channel, monitor mode, interface flags, or NetworkManager
  state. `--control-radios` exits 2 and does not open a socket.
- Do not read the other feeder. Not its code, not its API, not its UDP
  broadcasts, not its web UI, not its decoded output. The only input is raw
  frames from the owner's own hardware, through the kernel.
- No secrets in the repo. The ntfy token, if you use one, is an environment
  variable on the Pi. A config file that contains a token is rejected.

## What Linux and BlueZ actually allow

This was checked against the kernel and BlueZ interfaces, not against pev-01.
Treat the bullets below as the contract of this build, and confirm the ones
marked as such on the Pi.

### Wi-Fi

- An `AF_PACKET` / `SOCK_RAW` socket bound to an interface does not set
  promiscuous mode, does not set the interface up, and does not change its
  channel. Promiscuous mode would be a separate socket option. This code
  does not set it. Monitor mode already delivers frames received on the
  current channel.
- Before the socket is opened, SeerDrone reads `/sys/class/net/<iface>/type`
  and continues only for 803 (radiotap monitor) or 801 (802.11 monitor).
  Any other type is an error. The interface is not modified.
- The channel number is computed from the radiotap frequency. It is logged
  when it changes and never written back. If the driver omits the channel
  field, the log says the frequency is unknown and the frame is still decoded.
- Frames marked with a bad FCS are not decoded.
- SeerDrone hears only the channel the NIC is already on. If the other
  feeder hops, SeerDrone follows and misses everything else. It will not
  retune to follow a hop.
- Remote ID on Wi-Fi is management traffic in the clear (vendor elements and
  NAN action frames). Data frames are ignored except as a channel observation.
- Joining a NAN cluster would make the NIC transmit synchronization frames.
  This build does not join a cluster. It only parses action frames the
  monitor interface already received.
- The F3411 Wi-Fi body is a one-byte counter plus an ODID message or pack.
  A pack with no counter is also accepted, because the pack header carries
  its own length. Confirm the first live capture: if a known aircraft is
  silent here while the bytes are on the air, the vendor layout on that
  aircraft is different and the parser needs a fixture from the Pi.
- NAN optional fields are walked in Wi-Fi Aware order (binding bitmap,
  matching filter, service response filter, then service info). The service
  id is the first six bytes of SHA-256 of `org.opendroneid.remoteid`
  (`8869199d9209`). If a sender uses another layout, a scan for the ASTM OUI
  inside the management frame is the fallback.

### Bluetooth

- The monitor channel (`HCI_CHANNEL_MONITOR`, what `btmon` binds) is a tap.
  More than one client can hold it. Opening it does not stop `btmon` or
  another scanner, and it is not the exclusive user channel.
- The socket is receive-only in this program. No HCI command is written.
  Enabling a scan would be a command (`LE Set Scan Enable`). Passive mode
  does not send it.
- Consequence: if nothing else is scanning that controller, the feed stays
  empty. That is coexistence, not a failure. Advertising reports appear only
  after some other host stack has enabled scanning and the controller has
  delivered the events.
- Legacy reports hold one 25-byte ODID message. A message pack needs an
  extended advertising report. If the other scanner did not request extended
  reports, long-range Remote ID will be missing until a later build is
  allowed to enable its own scan.
- Extended reports whose data-status bits say the payload is incomplete are
  skipped. This build does not reassemble a payload split across events.
  A single HCI event's parameter length is one byte, so a maximum-size pack
  plus its advertising header can exceed one report. Ordinary packs of a
  few messages fit.
- The controller's duplicate filter still applies. Repeats the controller
  dropped are invisible, and this program cannot change the filter.
- On current mainline kernels the monitor tap sits on the receive path, so
  it can see traffic while another process holds the HCI user channel.
  Confirm that on pev-01's kernel. If the tap is empty while the other
  program is clearly scanning, the other program has the adapter in a way
  this tap cannot see. This build will not take the user channel to find out.
- RSSI 127 means "not available" and is stored as no RSSI.
- The monitor socket needs `CAP_NET_RAW` (or root). SeerDrone will not
  toggle rfkill or power the adapter. If the adapter is blocked, open fails.

### Both

- Interface and device names are checked against a short pattern before they
  are used in a sysfs path. The only sysfs reads are `.../type` and
  `.../address`.
- A dead socket exits 1 so systemd can restart. A configuration error
  (missing topic, refused control flag) exits 2, and the unit is set not
  to restart on 2.

## Run it on the Pi

Install from a checkout. The examples use `/opt/seerdrone-sentinel`. Replace
the interface names with the ones already in monitor mode. Do not change
those interfaces while checking the names.

```bash
sudo useradd --system --home /opt/seerdrone-sentinel --shell /usr/sbin/nologin sentinel
sudo install -d -o sentinel -g sentinel /opt/seerdrone-sentinel
sudo rsync -a --exclude .git ./ /opt/seerdrone-sentinel/
sudo chown -R sentinel:sentinel /opt/seerdrone-sentinel
python3 -m sentinel.cli selftest
python3 -m pytest tests -q
```

`python3` on Raspberry Pi OS is enough. No extra packages. Run the two checks
from the checkout before you enable the service.

Foreground, as root, once, so a permission error is obvious and so you can
watch `iw dev` in another terminal:

```bash
sudo python3 -m sentinel.cli live --passive \
    --wifi wlan1 --wifi wlan2 --ble hci0 \
    --lat 0.0 --lon 0.0 --radius-nm 1.5 \
    --effector ntfy
```

`--lat 0 --lon 0` is a placeholder. Set the sensor's real site or every
range is measured from the origin. The process logs a warning when the site
is still 0,0.

Environment, for the service (copy the example, then edit the copy):

```bash
sudo install -d -o root -g sentinel -m 0750 /etc/sentinel
sudo cp deploy/sentinel.env.example /etc/sentinel/sentinel.env
sudo chown root:sentinel /etc/sentinel/sentinel.env
sudo chmod 640 /etc/sentinel/sentinel.env
# optional JSON, also with no secrets:
sudo cp deploy/sentinel.config.json.example /etc/sentinel/sentinel.json
```

Precedence for `live` is command-line flag, then environment, then the JSON
file, then the built-in default. The topic is the exception inside ntfy:
`ntfy:TOPIC` on the command line wins, then `SENTINEL_NTFY_TOPIC`, then the
file. The token is environment only (`SENTINEL_NTFY_TOKEN`). A token,
password, or bearer key in the JSON file is an error.

Authorization is still required before any cue, including ntfy. Set
`SENTINEL_AUTHORITY`, `SENTINEL_AGENCY`, `SENTINEL_OPERATOR`,
`SENTINEL_VALID_FROM`, and `SENTINEL_VALID_TO`. The example file uses a wide
window so a bench test can notify. Narrow it when the node is left running.
An expired window rejects the cue and the phone stays quiet.

```bash
sudo cp deploy/sentinel.service /etc/systemd/system/sentinel.service
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel.service
journalctl -u sentinel -f
```

The unit runs as user `sentinel` with `CAP_NET_RAW` only. `CAP_NET_ADMIN` is
omitted because that capability can change interface mode and channel.
If the journal says the socket was not permitted, run the foreground command
as root long enough to tell a permission problem from a radio problem.
Adding `CAP_NET_ADMIN` is an operator decision; the code will not grow a
reason to use it.

Start SeerDrone after the other feeder has already put the Wi-Fi adapters in
monitor mode. If it starts first, the type check fails, the process exits 1,
and systemd tries again. It does not flip the interface itself.

### Replay a recorded frame

The live parsers are the replay parsers. A JSONL file can carry the raw
bytes:

```json
{"ts": 10.0, "transport": "wifi", "hex": "<radiotap + 802.11 frame>"}
{"ts": 11.0, "transport": "hci_mon", "hex": "<one HCI monitor record>"}
```

```bash
python3 -m sentinel.cli replay capture.jsonl --lat 0.0 --lon 0.0 --summary
```

`btmon` text logs and btsnoop files are not parsed. The monitor record above
is the byte layout the kernel socket returns, which is the feed `btmon`
reads. Capture a fixture on the Pi by logging those bytes; do not point
SeerDrone at the other program's export.

## Verify the other feeder is unaffected

Do this with the kernel's view of the process and the radios. Do not open
the other program's UI, UDP port, or decoded stream to perform the check.

Before starting SeerDrone, record:

```bash
ps -eo pid,lstart,cmd
iw dev
for i in wlan1 wlan2; do echo -n "$i type="; cat /sys/class/net/$i/type; done
nmcli -f DEVICE,STATE,CONNECTION device status
```

Use the real interface names. `iw dev` and `nmcli` here are for the operator.
SeerDrone does not run them.

Start SeerDrone. After it has been running for a minute, record the same
four commands again.

Unaffected means:

- The other feeder's PID from the first `ps` is still alive, same start time.
- `iw dev` still shows the same mode and the same channel on each adapter.
- `/sys/class/net/<iface>/type` is unchanged (803 or 801 while it is in
  monitor mode).
- `nmcli` device state is unchanged.
- The SeerDrone log shows `observed ... MHz (channel ...); radio left unchanged`
  and that channel matches what `iw dev` already showed. That is the proof
  the channel was read off a received frame, not programmed.

If any of those moved, stop the unit (`sudo systemctl stop sentinel`) and
compare again. This build has no code path that issues those changes; a
change means something else on the board reacted, or the other feeder hopped
on its own. The SeerDrone log will show a hop as a new observation. It will
not be the cause.

Also confirm SeerDrone did not transmit by construction: `sentinel selftest`
includes the no-transmit gate, and the receive handle has no send operation.
On the Pi, the process should hold the packet sockets and the monitor socket
and nothing that sets interface flags.

## Phone notifications

ntfy gets a short text post per graded alert. Priority is 5 at score 80 or
above, 4 at 50 or above, otherwise 3. The body is the kind, the UAS id, the
range, the bearing, the reasons, and the position. The token is an
`Authorization` header and is redacted if a cue error is printed.

Normal traffic stays quiet because the tracker does, not because ntfy has a
second policy:

- An allowlisted UAS id that is broadcasting an operator position is not
  alerted.
- A track scoring under 25 is not alerted.
- The same kind for the same UAS id is not alerted again for 30 seconds.
- A stale track (nothing for 10 seconds) is not graded.

A public ntfy server will deliver to anyone who can guess the topic. Use a
long topic name, or a self-hosted server, and a token if the server supports
one. Do not commit the topic if the topic itself is the secret; the example
file has a placeholder, not a real topic.

## Later: full control of the radios

Not in this build. `--control-radios` exits 2 so a unit file cannot turn it
on by mistake. Do the following only after the other feeder's process is
gone and a fresh `ps` confirms it. Two programs setting the channel will
fight, and this section is the handover, not a second mode you enable beside
the feeder.

1. Stop the other feeder. Confirm the PID is gone. Confirm with `iw dev`
   what mode and channel the adapters were left in.
2. A future SeerDrone change may then own the radios. It would still be
   receive-only. It would be allowed to set monitor mode and a fixed channel,
   and to enable a **passive** LE scan so advertising reports exist when
   nothing else is scanning. Passive scan does not send scan requests.
   Active scan does, and must not be used. Making the adapter discoverable
   advertises, which is a transmission, and must not be used. Joining a NAN
   cluster transmits synchronization frames, and must not be used.
3. A reasonable first survey, once the radios are free, is the 2.4 GHz
   adapter on channel 6 (2437 MHz), which is the usual channel for Remote ID
   beacons and NAN, and the 5 GHz adapter on one channel chosen after
   watching a sweep. Those are starting points, not a promise about where
   aircraft actually are.
4. The commands a future build would wrap, run by hand only after step 1,
   look like this. Replace the names. This build does not run them.

```bash
sudo ip link set wlan1 down
sudo iw dev wlan1 set type monitor
sudo ip link set wlan1 up
sudo iw dev wlan1 set channel 6
```

Bluetooth scan enable stays a code change, not a command to paste while the
other feeder is installed. When that change exists it has to use a passive
scan type and it has to stay out of the exclusive HCI user channel unless
the operator has decided SeerDrone is the only Bluetooth client.

Until that change is written, tested, and reviewed, pev-01 stays on the
passive path in this document.

## What the tests cover, and what the Pi still has to prove

Covered by `sentinel selftest` and `pytest` on a machine with no radios:

- Passive open reads sysfs type and opens a receive socket, and does not
  call anything that sets channel, mode, or interface state.
- A managed interface (sysfs type 1) and a missing interface refuse the open.
  The packet socket is not opened.
- The sysfs gate rejects paths other than `type` and `address`.
- The live source files do not name the usual radio-control tools.
- `--control-radios` and a `live` run with no devices exit 2 and do not open
  a socket.
- Beacon, probe response, NAN service descriptor, and the ASTM fallback are
  decoded from built frames, including a radiotap FCS flag and a bad-FCS drop.
- Legacy and extended HCI advertising reports round-trip, incomplete extended
  reports are dropped, a second adapter's events are ignored, and HCI
  commands are ignored.
- Those frames replay through `sentinel replay` as `wifi` and `hci_mon` JSONL.
- ntfy is a mocked HTTP POST. The token is a header, not the body. An
  allowlisted track, a low-score track, and a duplicate inside 30 seconds
  produce no post. A graded intruder produces one. A patrol replay produces
  none.
- The no-transmit gate still passes, and the receive handle exposes `recv` only.

Not covered here, because this environment has no Pi and no second feeder:

- Real monitor interfaces, real radiotap from the USB adapters, and whether
  type 803 is what those drivers publish.
- Whether the HCI monitor tap sees the other program's scan on that kernel.
- Whether extended advertising reports are enabled by whatever is already scanning.
- A phone actually receiving the ntfy post.
- systemd `AmbientCapabilities` on that Pi's systemd.
- The channel the other feeder actually uses, and whether it hops.

## Open questions

1. What are the interface names of the 2.4 GHz adapter and the 5 GHz adapter,
   and which sysfs type do they show while the other feeder is running?
2. Does that feeder sit on a fixed channel per adapter, or hop? Passive
   SeerDrone can only hear the current channel.
3. Does anything on the Pi already enable BLE scanning on `hci0` (or whichever
   adapter it is)? If not, the monitor feed stays empty until the handover
   in the previous section.
4. Kernel version and BlueZ version, and does the monitor tap show events
   while the other Bluetooth client is running?
5. Public ntfy.sh, or a server the owner runs? What topic, and is a token
   required? A short public topic is readable by anyone who guesses it.
6. The real latitude, longitude, and radius for pev-01. The examples use 0,0
   on purpose.
7. Should APPROACH and OBSERVATION reach the phone, or only INTRUSION? Today
   every alert the tracker emits is delivered. The tracker already drops
   allowlisted aircraft, low scores, and duplicates.
8. Do those USB drivers include the radiotap channel field and a trustworthy
   FCS flag?
9. Does the unit's `CAP_NET_RAW` as user `sentinel` open both sockets on that
   image, or does the kernel also demand `CAP_NET_ADMIN`?
