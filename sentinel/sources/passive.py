"""Receive-only capture on radios someone else already configured.

Passive mode is a closed set of operations:

* read ``/sys/class/net/<iface>/type`` or ``/sys/class/bluetooth/<hci>/address``
* open an ``AF_PACKET`` socket and ``recv`` on a monitor interface
* open an HCI monitor socket and ``recv``

There is no operation here that sets a channel, sets monitor mode, sets
interface flags, talks to NetworkManager, enables a Bluetooth scan, or
writes an HCI command. If the Wi-Fi interface is not already type 803
(radiotap monitor) or 801 (802.11 monitor), open fails and the interface
is left as it was. If nothing is scanning on Bluetooth, the monitor feed
stays quiet; this module will not start a scan.

``ReadOnlyHandle`` is the only wrapper around those descriptors. It
exposes ``recv``. The no-transmit check in ``selftest`` rejects a send
call anywhere in the package, and rejects a socket constructor outside
this file.
"""
from __future__ import annotations

import logging
import re
import select
import socket
import struct
import time

from ..f3411 import decode_pack
from .blobs import Frame
from .hci import (
    HCI_MON_EVENT_PKT,
    MonitorReassembler,
    advertising_from_event,
    hci_index,
)
from .wifi import freq_to_channel, parse_wifi_frame

log = logging.getLogger("sentinel.passive")

_IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,14}$")
_HCI_RE = re.compile(r"^hci\d+$")
_MONITOR_TYPES = {"801", "803"}
_ETH_P_ALL = 0x0003
_HCI_CHANNEL_MONITOR = 2
_HCI_DEV_NONE = 0xFFFF
_RECV = 8192


class PassiveError(RuntimeError):
    """Raised when passive mode refuses to touch a radio."""


class ReadOnlyHandle:
    """A bound descriptor with ``recv`` and no send operation."""

    def __init__(self, raw: socket.socket) -> None:
        self._fd = raw

    def recv(self, nbytes: int) -> bytes:
        return self._fd.recv(nbytes)

    def fileno(self) -> int:
        return self._fd.fileno()

    def settimeout(self, seconds: float | None) -> None:
        self._fd.settimeout(seconds)

    def close(self) -> None:
        self._fd.close()


class SystemGate:
    """The OS operations passive capture is allowed to perform.

    Tests replace this. Production uses the methods below and nothing else.
    """

    def read_text(self, path: str) -> str:
        if not _sysfs_allowed(path):
            raise PassiveError(
                f"passive mode only reads interface type or adapter address, not {path}")
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()

    def open_packet(self, iface: str) -> ReadOnlyHandle:
        return open_packet(iface)

    def open_hci_monitor(self) -> ReadOnlyHandle:
        return open_hci_monitor()


class ChannelLog:
    """Remember the channel each interface was observed on.

    Updated from radiotap headers of received frames. Never written back
    to the NIC. A repeat of the same frequency is not logged again.
    """

    def __init__(self) -> None:
        self.events: list[tuple[str, int | None, int | None]] = []
        self._last: dict[str, tuple[int | None, int | None]] = {}

    def observe(self, iface: str, freq_mhz: int | None) -> None:
        channel = freq_to_channel(freq_mhz) if freq_mhz else None
        key = (channel, freq_mhz)
        if self._last.get(iface) == key:
            return
        self._last[iface] = key
        self.events.append((iface, channel, freq_mhz))
        log.info("%s observed %s MHz (channel %s); radio left unchanged",
                 iface, freq_mhz, channel if channel is not None else "unknown")


class WifiSource:
    def __init__(self, iface: str, handle: ReadOnlyHandle, channels: ChannelLog) -> None:
        self.iface = iface
        self.handle = handle
        self.channels = channels

    def fileno(self) -> int:
        return self.handle.fileno()

    def read_frames(self) -> list[Frame]:
        try:
            data = self.handle.recv(_RECV)
        except (TimeoutError, BlockingIOError):
            return []
        if not data:
            return []
        parsed = parse_wifi_frame(data)
        if parsed is None:
            return []
        if parsed.freq_mhz:
            self.channels.observe(self.iface, parsed.freq_mhz)
        if not parsed.messages:
            return []
        return [Frame(time.time(), "wifi", parsed.messages, parsed.address, parsed.rssi,
                      freq_mhz=parsed.freq_mhz, channel=parsed.channel)]


class BleSource:
    def __init__(self, device: str, handle: ReadOnlyHandle) -> None:
        self.device = device
        self.handle = handle
        self.index = hci_index(device)
        self._asm = MonitorReassembler()

    def fileno(self) -> int:
        return self.handle.fileno()

    def read_frames(self) -> list[Frame]:
        try:
            data = self.handle.recv(_RECV)
        except (TimeoutError, BlockingIOError):
            return []
        if not data:
            return []
        frames: list[Frame] = []
        now = time.time()
        for opcode, index, payload in self._asm.feed(data):
            if opcode != HCI_MON_EVENT_PKT:
                continue
            if self.index is not None and index != self.index:
                continue
            for adv in advertising_from_event(opcode, payload):
                try:
                    messages = decode_pack(adv.payload)
                except ValueError:
                    continue
                if not messages:
                    continue
                frames.append(Frame(now, "ble_adv", messages, adv.address, adv.rssi_dbm))
        return frames


class PassiveCapture:
    """One passive session over any number of monitor ifaces and one HCI device."""

    def __init__(self, gate: SystemGate | None = None) -> None:
        self.gate = gate or SystemGate()
        self.channels = ChannelLog()
        self.sources: list[WifiSource | BleSource] = []

    def add_wifi(self, iface: str) -> None:
        handle = open_passive_wifi(iface, self.gate)
        self.sources.append(WifiSource(iface, handle, self.channels))

    def add_ble(self, device: str) -> None:
        handle = open_passive_ble(device, self.gate)
        self.sources.append(BleSource(device, handle))

    def poll(self, timeout: float = 1.0, wait=None) -> list[Frame]:
        if not self.sources:
            return []
        choose = wait or select.select
        readable, _unused_w, _unused_x = choose(self.sources, [], [], timeout)
        frames: list[Frame] = []
        for src in readable:
            frames.extend(src.read_frames())
        return frames

    def close(self) -> None:
        for src in self.sources:
            try:
                src.handle.close()
            except OSError:
                pass
        self.sources.clear()


def open_passive_wifi(iface: str, gate: SystemGate) -> ReadOnlyHandle:
    _check_iface(iface)
    path = f"/sys/class/net/{iface}/type"
    try:
        typ = gate.read_text(path).strip()
    except OSError as exc:
        raise PassiveError(
            f"cannot read {path} ({exc}); passive mode will not create or reconfigure it"
        ) from exc
    if typ not in _MONITOR_TYPES:
        raise PassiveError(
            f"{iface} sysfs type is {typ or 'empty'}, not monitor mode "
            f"({', '.join(sorted(_MONITOR_TYPES))}). Passive mode will not change it."
        )
    return gate.open_packet(iface)


def open_passive_ble(device: str, gate: SystemGate) -> ReadOnlyHandle:
    if not _HCI_RE.fullmatch(device):
        raise PassiveError(f"bluetooth device must look like hci0, got {device!r}")
    path = f"/sys/class/bluetooth/{device}/address"
    try:
        gate.read_text(path)
    except OSError as exc:
        raise PassiveError(
            f"cannot read {path} ({exc}); passive mode will not power the adapter"
        ) from exc
    return gate.open_hci_monitor()


def open_packet(iface: str) -> ReadOnlyHandle:
    """Bind an ``AF_PACKET`` socket and return a receive-only handle.

    Binding this way does not set promiscuous mode, does not set the
    interface up, and does not change its channel. Monitor mode already
    delivers received frames on the current channel.
    """
    _check_iface(iface)
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(_ETH_P_ALL))
    try:
        raw.bind((iface, 0))
    except OSError:
        raw.close()
        raise
    handle = ReadOnlyHandle(raw)
    handle.settimeout(0.5)
    return handle


def open_hci_monitor() -> ReadOnlyHandle:
    """Bind the HCI monitor channel and return a receive-only handle.

    ``HCI_CHANNEL_MONITOR`` is a tap. It is not the raw command channel
    and not the exclusive user channel. Writes are not used.
    """
    family = socket.AF_BLUETOOTH
    raw = socket.socket(family, socket.SOCK_RAW, socket.BTPROTO_HCI)
    address = struct_hci_address(family)
    try:
        raw.bind(address)
    except OSError:
        raw.close()
        raise
    handle = ReadOnlyHandle(raw)
    handle.settimeout(0.5)
    return handle


def struct_hci_address(family: int) -> bytes:
    return struct.pack("HHH", family, _HCI_DEV_NONE, _HCI_CHANNEL_MONITOR)


def _check_iface(iface: str) -> None:
    if not _IFACE_RE.fullmatch(iface):
        raise PassiveError(f"refusing interface name {iface!r}")


def _sysfs_allowed(path: str) -> bool:
    if path.startswith("/sys/class/net/") and path.endswith("/type"):
        return True
    if path.startswith("/sys/class/bluetooth/") and path.endswith("/address"):
        return True
    return False
