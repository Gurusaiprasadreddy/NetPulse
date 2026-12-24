"""Network interface discovery and authorization helpers (independent of FastAPI)."""

import platform
from typing import Any

from pydantic import BaseModel, Field

from app.capture.exceptions import (
    InterfaceNotFoundError,
    NpcapUnavailableError,
    UnauthorizedInterfaceError,
)


class NetworkInterfaceInfo(BaseModel):
    """Metadata describing a local host network interface."""

    name: str
    description: str
    device_name: str
    ips: list[str] = Field(default_factory=list)
    mac: str | None = None
    is_loopback: bool = False
    is_up: bool = False
    authorized: bool = True


def _is_loopback(name: str, description: str, ips: list[str]) -> bool:
    lowered = f"{name} {description}".lower()
    if "loopback" in lowered:
        return True
    return any(ip == "127.0.0.1" or ip == "::1" for ip in ips)


def _has_active_ip(ips: list[str]) -> bool:
    """Return True if the interface carries at least one non-APIPA IP address."""
    for ip in ips:
        if not ip.startswith("169.254."):
            return True
    return False


def _is_authorized(iface: NetworkInterfaceInfo, allowlist: list[str] | None) -> bool:
    if not allowlist:
        return True
    normalized = {item.strip().lower() for item in allowlist if item.strip()}
    candidates = {
        iface.name.lower(),
        iface.description.lower(),
        iface.device_name.lower(),
    }
    return bool(normalized & candidates)


def discover_interfaces(allowlist: list[str] | None = None) -> list[NetworkInterfaceInfo]:
    """Enumerate available local network interfaces via Scapy."""
    try:
        from scapy.all import conf
    except Exception as exc:
        raise NpcapUnavailableError(f"Scapy packet subsystem could not load: {exc}") from exc

    results: list[NetworkInterfaceInfo] = []

    if platform.system() == "Windows":
        try:
            from scapy.arch.windows import get_windows_if_list

            win_ifaces: list[dict[str, Any]] = get_windows_if_list()
        except Exception as exc:
            raise NpcapUnavailableError(
                f"Failed to enumerate Windows interfaces (check Npcap installation): {exc}"
            ) from exc

        # Map GUID -> Scapy pcap device name if available
        pcap_by_name = {
            getattr(dev, "name", ""): getattr(dev, "network_name", "")
            for dev in conf.ifaces.values()
        }

        for item in win_ifaces:
            name = str(item.get("name") or item.get("description") or "Unknown")
            description = str(item.get("description") or name)
            guid = str(item.get("guid") or "")
            raw_ips = [str(ip) for ip in (item.get("ips") or []) if ip]
            mac = str(item.get("mac")) if item.get("mac") else None
            loopback = _is_loopback(name, description, raw_ips)

            if loopback:
                device_name = pcap_by_name.get(name) or r"\Device\NPF_Loopback"
            else:
                device_name = pcap_by_name.get(name) or (rf"\Device\NPF_{guid}" if guid else name)

            info = NetworkInterfaceInfo(
                name=name,
                description=description,
                device_name=device_name,
                ips=raw_ips,
                mac=mac,
                is_loopback=loopback,
                is_up=_has_active_ip(raw_ips),
            )
            info.authorized = _is_authorized(info, allowlist)
            results.append(info)
        return results

    # Non-Windows fallback (Linux/macOS portability)
    for dev in conf.ifaces.values():
        name = str(getattr(dev, "name", "unknown"))
        description = str(getattr(dev, "description", name))
        device_name = str(getattr(dev, "network_name", name))
        # Scapy groups the addresses by IP version: {4: [...], 6: [...]}
        ips = [str(ip) for group in (getattr(dev, "ips", None) or {}).values() for ip in group if ip]
        info = NetworkInterfaceInfo(
            name=name,
            description=description,
            device_name=device_name,
            ips=ips,
            mac=getattr(dev, "mac", None),
            is_loopback=_is_loopback(name, description, ips),
            is_up=_has_active_ip(ips),
        )
        info.authorized = _is_authorized(info, allowlist)
        results.append(info)

    return results


def select_authorized_interface(
    identifier: str,
    allowlist: list[str] | None = None,
) -> NetworkInterfaceInfo:
    """Resolve and validate an authorized local network interface by name, description, or device path."""
    target = identifier.strip().lower()
    if not target:
        raise InterfaceNotFoundError("Interface identifier cannot be empty.")

    interfaces = discover_interfaces(allowlist=allowlist)
    for iface in interfaces:
        if target in {
            iface.name.lower(),
            iface.description.lower(),
            iface.device_name.lower(),
        }:
            if not iface.authorized:
                raise UnauthorizedInterfaceError(
                    f"Interface '{iface.name}' is not in the authorized interface allowlist."
                )
            return iface

    raise InterfaceNotFoundError(f"Network interface '{identifier}' was not found on this host.")
