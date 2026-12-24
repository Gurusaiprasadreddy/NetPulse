"""Real-time stream for the dashboard."""

from typing import Any

import anyio
from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect

from app.api.deps import MonitorDep
from app.services.ipinfo import IpInfo

router = APIRouter(tags=["Live"])


def _with_owner(host: dict[str, Any], info: IpInfo) -> dict[str, Any]:
    """Add country and network owner. Only public addresses have one."""
    known = info.lookup(host["ip"]) if host["scope"] == "internet" else {"country": None, "owner": None}
    return {**host, **known}


@router.get("/analytics/live")
async def live_snapshot(monitor: MonitorDep) -> dict[str, Any]:
    """The same data the WebSocket sends every second."""
    return monitor.snapshot()


@router.get("/analytics/hosts")
async def live_hosts(monitor: MonitorDep, request: Request) -> dict[str, Any]:
    """Every IP address seen in the running session."""
    info: IpInfo = request.app.state.ip_info
    found = monitor.analytics.hosts()
    return {**found, "owners_available": info.ready, "hosts": [_with_owner(h, info) for h in found["hosts"]]}


@router.get("/analytics/hosts/{ip}")
async def live_host(ip: str, monitor: MonitorDep, request: Request) -> dict[str, Any]:
    detail = monitor.analytics.host_detail(ip)
    if detail is None:
        raise HTTPException(404, "This address has not been seen in the current session")
    return _with_owner(detail, request.app.state.ip_info)


@router.websocket("/ws/live")
async def live_stream(ws: WebSocket) -> None:
    """Sends {"type": "snapshot" | "alert" | "health" | "status" | "error", "data": ...}."""
    state = ws.app.state
    await ws.accept()
    queue = state.broadcaster.subscribe()

    async def send() -> None:
        try:
            await ws.send_json({"type": "snapshot", "data": state.monitor.snapshot()})
            await ws.send_json({"type": "health", "data": state.health_monitor.snapshot()})
            while True:
                await ws.send_json(await queue.get())
        except (WebSocketDisconnect, RuntimeError):
            pass  # the browser left while a message was on its way

    try:
        async with anyio.create_task_group() as tasks:
            tasks.start_soon(send)
            while (await ws.receive())["type"] != "websocket.disconnect":
                pass
            tasks.cancel_scope.cancel()
    finally:
        state.broadcaster.unsubscribe(queue)
