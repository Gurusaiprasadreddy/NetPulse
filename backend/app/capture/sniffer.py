"""Independent Scapy live packet capture & offline .pcap reader (decoupled from FastAPI)."""

import logging
from pathlib import Path
import platform
import queue
import struct
import threading
import time
from typing import Any

from scapy.config import conf
from scapy.error import Scapy_Exception
from scapy.layers.l2 import Ether, Loopback
from scapy.sendrecv import AsyncSniffer
from scapy.utils import RawPcapReader

from app.capture.exceptions import CaptureError, InvalidFilterError, NpcapUnavailableError
from app.capture.filters import validate_bpf_filter
from app.capture.interfaces import NetworkInterfaceInfo, select_authorized_interface
from app.protocols.fast_parser import LINK_ETHERNET, LINK_LOOPBACK, parse_frame
from app.protocols.parser import parse_packet
from app.protocols.schemas import PacketMetadata


logger = logging.getLogger(__name__)


class _RawFrame:
    """One undecoded packet. Decoding every layer with Scapy would limit capture to about 30 Mbps."""

    __slots__ = ("layer", "data", "time", "sniffed_on")

    def __init__(self, layer: Any, data: bytes, timestamp: float) -> None:
        self.layer, self.data, self.time = layer, data, timestamp
        self.sniffed_on = None  # set by Scapy

    @classmethod
    def read(cls, sock: Any) -> "_RawFrame | None":
        layer, data, timestamp = sock.recv_raw()
        return cls(layer, data, float(timestamp or time.time())) if data else None


def parse_raw(data: bytes, layer: Any, timestamp: float, size: int | None = None) -> PacketMetadata:
    """Use the fast parser when possible, otherwise let Scapy decode the frame."""
    link = LINK_ETHERNET if layer is Ether else LINK_LOOPBACK if layer is Loopback else None
    metadata = parse_frame(data, link, timestamp, size) if link else None
    if metadata is None:
        try:
            packet = layer(data)
        except Exception:
            packet = conf.raw_layer(data)
        packet.time = timestamp
        if size is not None:
            packet.wirelen = size
        metadata = parse_packet(packet)
    return metadata


class PacketCaptureEngine:
    """Thread-safe Scapy packet capture producer emitting metadata only."""

    def __init__(
        self,
        max_queue_size: int = 10000,
        authorized_interfaces: list[str] | None = None,
    ) -> None:
        self._queue: queue.Queue[PacketMetadata] = queue.Queue(maxsize=max_queue_size)
        self._authorized_interfaces = authorized_interfaces
        self._lock = threading.Lock()
        self._sniffer: AsyncSniffer | None = None
        self._active_interface: NetworkInterfaceInfo | None = None
        self._captured_count: int = 0
        self._dropped_count: int = 0
        self._driver_drops: int = 0
        self._socket: Any = None
        self._last_error: str | None = None

    @property
    def is_running(self) -> bool:
        """Return True while the Scapy AsyncSniffer thread is active."""
        with self._lock:
            return self._sniffer is not None and bool(getattr(self._sniffer, "running", False))

    @property
    def active_interface(self) -> NetworkInterfaceInfo | None:
        """Return currently selected interface metadata, if any."""
        return self._active_interface

    @property
    def stats(self) -> dict[str, Any]:
        """Return capture counters and error state."""
        if self.is_running:
            self._update_driver_drops()
        return {
            "running": self.is_running,
            "captured_count": self._captured_count,
            "dropped_count": self._dropped_count + self._driver_drops,
            "queue_depth": self._queue.qsize(),
            "last_error": self._last_error,
            "interface": self._active_interface.name if self._active_interface else None,
        }

    def _on_packet(self, frame: "_RawFrame") -> None:
        """Parse packet into metadata immediately so payloads never enter the queue."""
        metadata = parse_raw(frame.data, frame.layer, frame.time)
        try:
            self._queue.put_nowait(metadata)
            self._captured_count += 1
        except queue.Full:
            self._dropped_count += 1

    def start(
        self,
        interface_identifier: str,
        bpf_filter: str | None = None,
        packet_count: int = 0,
    ) -> NetworkInterfaceInfo:
        """Start live capture on an authorized local interface."""
        with self._lock:
            if self._sniffer is not None and getattr(self._sniffer, "running", False):
                raise CaptureError("Packet capture is already running.")

            iface = select_authorized_interface(
                interface_identifier, allowlist=self._authorized_interfaces
            )
            validated_filter = validate_bpf_filter(bpf_filter)

            self._captured_count = 0
            self._dropped_count = 0
            self._driver_drops = 0
            self._last_error = None
            self._active_interface = iface

            try:
                ready = threading.Event()
                # Opening the socket here reports driver, permission and filter errors directly
                sock = conf.L2listen(iface=iface.device_name or iface.name, filter=validated_filter)
                if iface.is_loopback and platform.system() == "Linux":
                    # Linux reports each loopback packet twice, leaving and arriving. Scapy skips the
                    # leaving copy only on sockets that can also send.
                    sock.outs = sock.ins
                sock.recv = lambda *_args, **_kwargs: _RawFrame.read(sock)
                self._socket = sock
                sniffer = AsyncSniffer(
                    opened_socket=sock,
                    prn=self._on_packet,
                    store=False,
                    count=packet_count,
                    started_callback=ready.set,
                )
                sniffer.start()
                self._wait_until_listening(sniffer, ready)
                self._sniffer = sniffer
            except CaptureError as exc:
                self._close_socket()
                self._last_error = str(exc)
                raise
            except PermissionError as exc:
                self._last_error = "Insufficient privileges to capture on this interface."
                raise CaptureError(self._last_error) from exc
            except Scapy_Exception as exc:
                msg = str(exc)
                self._last_error = msg
                if "filter" in msg.lower() or "compile" in msg.lower():
                    raise InvalidFilterError(f"Invalid BPF filter '{validated_filter}': {msg}") from exc
                if "npcap" in msg.lower() or "pcap" in msg.lower():
                    raise NpcapUnavailableError(f"Npcap capture driver error: {msg}") from exc
                raise CaptureError(f"Capture failed to start: {msg}") from exc
            except Exception as exc:
                self._last_error = f"{type(exc).__name__}: {exc}"
                raise CaptureError(self._last_error) from exc

            return iface

    def _close_socket(self) -> None:
        if self._socket is not None:
            self._socket.close()
            self._socket = None

    def _update_driver_drops(self) -> None:
        """Ask the capture driver how many packets it discarded because Python was too slow."""
        try:
            handle = getattr(getattr(self._socket, "pcap_fd", None), "pcap", None)
            if handle is not None:
                from ctypes import byref

                from scapy.libs.winpcapy import pcap_stat, pcap_stats

                stats = pcap_stat()
                if pcap_stats(handle, byref(stats)) == 0:
                    self._driver_drops = int(stats.ps_drop)
            elif self._socket is not None and platform.system() == "Linux":
                # PACKET_STATISTICS: (received, dropped) since the last call
                raw = self._socket.ins.getsockopt(263, 6, 8)
                self._driver_drops += struct.unpack("II", raw)[1]
        except Exception as exc:  # only a statistic: never let it break capture
            logger.debug("Driver statistics unavailable: %s", exc)

    @staticmethod
    def _wait_until_listening(sniffer: AsyncSniffer, ready: threading.Event, timeout: float = 5.0) -> None:
        """Block until the capture socket is open so no early packets are missed.

        AsyncSniffer opens its socket on a background thread, so driver/filter errors
        surface there. Re-raise them here to give the caller a real error message.
        """
        deadline = time.monotonic() + timeout
        while not ready.wait(0.05):
            error = getattr(sniffer, "exception", None)
            if error is not None:
                raise error
            if not sniffer.thread.is_alive():
                raise CaptureError("The capture thread exited before it started listening.")
            if time.monotonic() > deadline:
                raise CaptureError("Timed out while opening the capture interface.")

    def stop(self, timeout: float = 5.0) -> dict[str, Any]:
        """Stop live packet capture cleanly and return final capture counters."""
        with self._lock:
            sniffer = self._sniffer
            if sniffer is not None:
                try:
                    if getattr(sniffer, "running", False):
                        sniffer.stop(join=True)
                    elif getattr(sniffer, "thread", None) is not None:
                        sniffer.join(timeout=timeout)
                except Exception as exc:
                    self._last_error = f"Stop error: {exc}"
                finally:
                    self._sniffer = None
                    self._update_driver_drops()
                    self._close_socket()
        # Read stats only after releasing the lock: `stats` -> `is_running` re-acquires it.
        return self.stats

    def drain_metadata(self, max_items: int = 1000) -> list[PacketMetadata]:
        """Drain up to max_items parsed PacketMetadata entries from the queue."""
        items: list[PacketMetadata] = []
        while len(items) < max_items:
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return items

    @staticmethod
    def read_pcap_file(file_path: str | Path, max_packets: int | None = None) -> list[PacketMetadata]:
        """Read an offline .pcap/.pcapng file into metadata-only records (optionally capped)."""
        path = Path(file_path)
        if not path.exists() or not path.is_file():
            raise CaptureError(f"PCAP file not found: {path}")

        records: list[PacketMetadata] = []
        try:
            with RawPcapReader(str(path)) as reader:
                for data, info in reader:
                    # .pcap stores one link type per file and .pcapng one per interface
                    if hasattr(info, "tsresol"):
                        link_type = info.linktype
                        timestamp = ((info.tshigh << 32) + info.tslow) / info.tsresol
                    else:
                        link_type = reader.linktype
                        timestamp = info.sec + info.usec / (1e9 if reader.nano else 1e6)
                    layer = conf.l2types.num2layer.get(link_type, conf.raw_layer)
                    records.append(parse_raw(data, layer, timestamp, info.wirelen))
                    if max_packets is not None and len(records) >= max_packets:
                        break
        except Exception as exc:
            raise CaptureError(f"Failed to read PCAP file '{path.name}': {exc}") from exc
        return records
