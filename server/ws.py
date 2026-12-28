"""WebSocket lệnh khẩn dưới 5 giây (docs/API.md mục 4d)."""

import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import sessionmaker

from server import devices, heartbeat
from server.db import get_session_factory
from server.models import Device, utcnow
from server.realtime import CLOSE_AUTH, Close, hub

router = APIRouter(prefix="/api/v1")

Sessions = Annotated[sessionmaker, Depends(get_session_factory)]


def _bearer(header: str | None) -> str:
    scheme, _, token = (header or "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


async def _until_disconnected(ws: WebSocket) -> None:
    while (await ws.receive())["type"] != "websocket.disconnect":
        pass


@router.websocket("/ws")
async def device_socket(ws: WebSocket, sessions: Sessions):
    def authenticate() -> str:
        with sessions() as db:
            return devices.device_from_access_token(db, _bearer(ws.headers.get("authorization"))).id

    def payload(device_id: str) -> dict | None:
        with sessions() as db:
            device = db.get(Device, device_id)
            if device is None or device.revoked_at is not None:
                return None
            return heartbeat.pending_payload(db, device, utcnow())

    await ws.accept()
    try:
        device_id = await run_in_threadpool(authenticate)
    except devices.DeviceAuthError as e:
        await ws.close(CLOSE_AUTH, e.code)
        return

    connection = hub.connect(device_id)
    connection.queue.put_nowait(None)
    gone = asyncio.create_task(_until_disconnected(ws))
    waiting = None
    try:
        while True:
            waiting = asyncio.create_task(connection.queue.get())
            await asyncio.wait({waiting, gone}, return_when=asyncio.FIRST_COMPLETED)
            if gone.done():
                return
            item = waiting.result()
            if not isinstance(item, Close):
                message = await run_in_threadpool(payload, device_id)
                if message is not None:
                    await ws.send_json(message)
                    continue
                item = Close(CLOSE_AUTH, "revoked")
            await ws.close(item.code, item.reason)
            return
    except (WebSocketDisconnect, RuntimeError):
        return
    finally:
        hub.disconnect(connection)
        for task in (gone, waiting):
            if task is not None:
                task.cancel()
