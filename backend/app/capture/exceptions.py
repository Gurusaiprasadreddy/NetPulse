"""Custom exceptions for the independent Scapy packet capture engine."""


class CaptureError(Exception):
    """Base exception for packet capture and interface discovery failures."""


class InterfaceNotFoundError(CaptureError):
    """Raised when the requested network interface cannot be found."""


class InterfaceNotConnectedError(CaptureError):
    """Raised when the interface has no link, so a capture would stay empty."""


class UnauthorizedInterfaceError(CaptureError):
    """Raised when capture is attempted on an interface outside the authorized allowlist."""


class NpcapUnavailableError(CaptureError):
    """Raised when Npcap or packet capture drivers are unavailable on the host."""


class InvalidFilterError(CaptureError):
    """Raised when a BPF capture filter fails validation."""
