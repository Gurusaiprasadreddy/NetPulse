"""Tests for independent Windows/host network interface discovery and authorization."""

import pytest

from app.capture.exceptions import InterfaceNotFoundError, UnauthorizedInterfaceError
from app.capture.interfaces import discover_interfaces, select_authorized_interface


def test_discover_interfaces_returns_host_adapters() -> None:
    """Interface discovery should return at least one local interface with name and description."""
    interfaces = discover_interfaces()
    assert len(interfaces) >= 1
    assert all(iface.name and iface.description and iface.device_name for iface in interfaces)


def test_select_authorized_interface_and_allowlist() -> None:
    """Selecting an interface respects optional allowlist and rejects unknown interfaces."""
    interfaces = discover_interfaces()
    chosen = interfaces[0]

    selected = select_authorized_interface(chosen.name, allowlist=[chosen.name])
    assert selected.name == chosen.name
    assert selected.authorized is True

    with pytest.raises(UnauthorizedInterfaceError):
        select_authorized_interface(chosen.name, allowlist=["NonExistentAllowedAdapterOnly"])

    with pytest.raises(InterfaceNotFoundError):
        select_authorized_interface("DefinitelyNotARealInterface_XYZ")
