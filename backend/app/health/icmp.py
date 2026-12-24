"""ICMP echo ("ping") with a settable TTL, the building block for ping and traceroute.

Windows: uses the IP Helper API (IcmpSendEcho), which works without administrator rights.
Linux/macOS: builds the ICMP packet by hand on a raw socket, which needs root/CAP_NET_RAW.
"""

from dataclasses import dataclass
import itertools
import os
import platform
import socket
import struct
import time

# 32 bytes like the Windows ping tool. Keep the length even: a 31-byte payload never got a
# "TTL expired" answer from the first router on the network where this was tested.
_PAYLOAD = b"NetPulse-probe-0123456789abcdefg"
_sequence = itertools.count(1)


@dataclass(frozen=True, slots=True)
class EchoResult:
    status: str  # reply | ttl_expired | unreachable | timeout
    address: str | None = None
    rtt_ms: float | None = None


def checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071): one's-complement sum of 16-bit words."""
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_echo_request(identifier: int, sequence: int, payload: bytes = _PAYLOAD) -> bytes:
    """ICMP header: type=8 (echo request), code=0, checksum, identifier, sequence."""
    header = struct.pack("!BBHHH", 8, 0, 0, identifier, sequence)
    return struct.pack("!BBHHH", 8, 0, checksum(header + payload), identifier, sequence) + payload


def parse_icmp_reply(packet: bytes, identifier: int, sequence: int) -> str | None:
    """Match a raw IPv4 packet to our request. Returns a status, or None if it is not ours."""
    if len(packet) < 28:
        return None
    ip_len = (packet[0] & 0x0F) * 4
    icmp = packet[ip_len:]
    if len(icmp) < 8:
        return None
    icmp_type = icmp[0]
    if icmp_type == 0:
        return "reply" if struct.unpack("!HH", icmp[4:8]) == (identifier, sequence) else None
    if icmp_type in (3, 11):
        # Routers quote the start of the packet they rejected: IP header + our ICMP header
        inner = icmp[8:]
        if len(inner) < 20:
            return None
        inner_len = (inner[0] & 0x0F) * 4
        quoted = inner[inner_len : inner_len + 8]
        if len(quoted) == 8 and quoted[0] == 8 and struct.unpack("!HH", quoted[4:8]) == (identifier, sequence):
            return "ttl_expired" if icmp_type == 11 else "unreachable"
    return None


def _echo_raw_socket(address: str, ttl: int, timeout: float) -> EchoResult:
    identifier, sequence = os.getpid() & 0xFFFF, next(_sequence) & 0xFFFF
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        start = time.perf_counter()
        sock.sendto(build_echo_request(identifier, sequence), (address, 0))
        while (remaining := timeout - (time.perf_counter() - start)) > 0:
            sock.settimeout(remaining)
            try:
                packet, sender = sock.recvfrom(2048)
            except TimeoutError:
                break
            status = parse_icmp_reply(packet, identifier, sequence)
            if status:
                return EchoResult(status, sender[0], (time.perf_counter() - start) * 1000)
    return EchoResult("timeout")


def _echo_windows(address: str, ttl: int, timeout: float) -> EchoResult:
    import ctypes
    from ctypes import wintypes

    class IpOptions(ctypes.Structure):
        _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                    ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]

    class IcmpEchoReply(ctypes.Structure):
        _fields_ = [("Address", ctypes.c_uint32), ("Status", ctypes.c_uint32), ("RoundTripTime", ctypes.c_uint32),
                    ("DataSize", ctypes.c_ushort), ("Reserved", ctypes.c_ushort), ("Data", ctypes.c_void_p),
                    ("Options", IpOptions)]

    api = ctypes.WinDLL("iphlpapi")
    api.IcmpCreateFile.restype = wintypes.HANDLE
    api.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    api.IcmpSendEcho.argtypes = [
        wintypes.HANDLE, ctypes.c_uint32, ctypes.c_char_p, wintypes.WORD,
        ctypes.POINTER(IpOptions), ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
    ]
    handle = api.IcmpCreateFile()
    if handle in (None, wintypes.HANDLE(-1).value):
        raise OSError("Windows refused to open an ICMP handle")
    try:
        options = IpOptions(Ttl=ttl)
        buffer = ctypes.create_string_buffer(ctypes.sizeof(IcmpEchoReply) + len(_PAYLOAD) + 64)
        destination = struct.unpack("<I", socket.inet_aton(address))[0]
        start = time.perf_counter()
        count = api.IcmpSendEcho(handle, destination, _PAYLOAD, len(_PAYLOAD), ctypes.byref(options),
                                 buffer, len(buffer), int(timeout * 1000))
        elapsed = (time.perf_counter() - start) * 1000
        if not count:
            return EchoResult("timeout")
        reply = IcmpEchoReply.from_buffer_copy(buffer)
        status = {0: "reply", 11013: "ttl_expired", 11014: "ttl_expired", 11010: "timeout"}.get(
            reply.Status, "unreachable"
        )
        if status == "timeout":
            return EchoResult("timeout")
        return EchoResult(status, socket.inet_ntoa(struct.pack("<I", reply.Address)), elapsed)
    finally:
        api.IcmpCloseHandle(handle)


def send_echo(address: str, ttl: int = 64, timeout: float = 1.0) -> EchoResult:
    """Send one ICMP echo request to an IPv4 address and wait for the answer."""
    if platform.system() == "Windows":
        return _echo_windows(address, ttl, timeout)
    return _echo_raw_socket(address, ttl, timeout)
