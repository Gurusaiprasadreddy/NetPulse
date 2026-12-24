"""Tests for independent Windows/host network interface discovery and authorization."""

from ipaddress import ip_address

import pytest

from app.capture import interfaces as module
from app.capture.exceptions import InterfaceNotConnectedError, InterfaceNotFoundError, UnauthorizedInterfaceError
from app.capture.interfaces import discover_interfaces, select_authorized_interface


def test_discover_interfaces_returns_host_adapters() -> None:
    """Interface discovery should return at least one local interface with name and description."""
    interfaces = discover_interfaces()
    assert len(interfaces) >= 1
    assert all(iface.name and iface.description and iface.device_name for iface in interfaces)
    for iface in interfaces:
        for ip in iface.ips:
            ip_address(ip.split("%")[0])  # raises if it is not an address
    assert any(iface.is_loopback for iface in interfaces)


def test_select_authorized_interface_and_allowlist() -> None:
    """Selecting an interface respects optional allowlist and rejects unknown interfaces."""
    interfaces = discover_interfaces()
    chosen = next(i for i in interfaces if i.is_loopback)

    selected = select_authorized_interface(chosen.name, allowlist=[chosen.name])
    assert selected.name == chosen.name
    assert selected.authorized is True

    with pytest.raises(UnauthorizedInterfaceError):
        select_authorized_interface(chosen.name, allowlist=["NonExistentAllowedAdapterOnly"])

    with pytest.raises(InterfaceNotFoundError):
        select_authorized_interface("DefinitelyNotARealInterface_XYZ")


def test_disconnected_interface_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows lists unused Wi-Fi Direct adapters with an address, but a capture there stays empty."""
    loopback = next(i for i in discover_interfaces() if i.is_loopback)
    assert loopback.is_up
    monkeypatch.setattr(module, "_link_states", lambda: {loopback.name: False})
    with pytest.raises(InterfaceNotConnectedError, match="not connected"):
        select_authorized_interface(loopback.name)
