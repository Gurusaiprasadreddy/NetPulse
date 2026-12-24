"""Start and stop monitoring, list interfaces, import capture files."""

import asyncio
from pathlib import Path
import tempfile
from typing import Any

from fastapi import APIRouter, HTTPException, UploadFile
from pydantic import BaseModel, Field

from app.api.deps import MonitorDep
from app.capture.exceptions import CaptureError
from app.capture.filters import BPF_PRESETS
from app.capture.interfaces import discover_interfaces
from app.core.config import get_settings

router = APIRouter(prefix="/capture", tags=["Capture"])


class StartRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=300)
    bpf_filter: str | None = Field(default=None, max_length=200)


@router.get("/interfaces")
async def list_interfaces() -> dict[str, Any]:
    """Network adapters that currently have an IP address, plus filter presets."""
    try:
        found = await asyncio.to_thread(discover_interfaces, get_settings().authorized_interface_list)
    except CaptureError as exc:
        raise HTTPException(503, str(exc)) from exc
    usable = [i for i in found if i.ips and i.authorized]
    # A 169.254.x.x address means that no router answered, so other interfaces are more useful
    usable.sort(key=lambda i: (not i.is_up, i.is_loopback, all(ip.startswith(("169.254.", "fe80:")) for ip in i.ips),
                               "virtual" in i.description.lower(), i.name))
    return {
        "interfaces": [i.model_dump(include={"name", "description", "ips", "is_loopback", "is_up"}) for i in usable],
        "filter_presets": BPF_PRESETS,
    }


@router.get("/status")
async def capture_status(monitor: MonitorDep) -> dict[str, Any]:
    return monitor.status()


@router.post("/start")
async def start_capture(body: StartRequest, monitor: MonitorDep) -> dict[str, Any]:
    """Start live capture. Only monitor networks you own or are allowed to monitor."""
    try:
        await monitor.start_live(body.interface, body.bpf_filter)
    except CaptureError as exc:
        raise HTTPException(409 if monitor.is_running else 400, str(exc)) from exc
    return monitor.status()


@router.post("/demo")
async def start_demo(monitor: MonitorDep) -> dict[str, Any]:
    """Start simulated traffic with scripted attacks. Nothing is sent on the network."""
    try:
        await monitor.start_demo()
    except CaptureError as exc:
        raise HTTPException(409, str(exc)) from exc
    return monitor.status()


@router.post("/stop")
async def stop_capture(monitor: MonitorDep) -> dict[str, Any]:
    await monitor.stop()
    return monitor.status()


@router.post("/pcap")
async def import_pcap(file: UploadFile, monitor: MonitorDep) -> dict[str, Any]:
    """Analyse a .pcap/.pcapng file saved by Wireshark or tcpdump."""
    name = Path(file.filename or "capture.pcap").name
    suffix = Path(name).suffix.lower()
    if suffix not in {".pcap", ".pcapng", ".cap"}:
        raise HTTPException(400, "Choose a .pcap, .pcapng or .cap file.")
    limit = get_settings().pcap_max_mb * 1024 * 1024
    # The upload holds packet contents, so it is deleted as soon as the metadata is extracted
    with tempfile.TemporaryDirectory(prefix="netpulse-", ignore_cleanup_errors=True) as folder:
        path = Path(folder) / f"upload{suffix}"
        size = 0
        with path.open("wb") as out:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"The file is larger than {get_settings().pcap_max_mb} MB.")
                out.write(chunk)
        try:
            return await monitor.import_pcap(path, name)
        except CaptureError as exc:
            raise HTTPException(400, str(exc)) from exc
