"""WebSocket: gửi bù các sự kiện đã lỡ theo seq, rồi gửi tiếp sự kiện mới."""
import asyncio
import json

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from .. import db
from ..security import token_ok
from ..worker.hub import hub
from .scans import events_after, scan_json

router = APIRouter()


@router.websocket("/ws/scans/{scan_id}")
async def scan_socket(sock: WebSocket, scan_id: str, after: int = 0):
    await sock.accept()
    try:
        first = json.loads(await asyncio.wait_for(sock.receive_text(), 3))
        if not (isinstance(first, dict) and token_ok(first.get("token"))):
            raise ValueError
    except (TimeoutError, ValueError, WebSocketDisconnect):
        return await _close(sock, 1008)
    q = hub.subscribe(scan_id)  # đăng ký trước khi đọc bù để không lọt sự kiện nào ở giữa
    try:
        snap, backlog = await asyncio.to_thread(_load, scan_id, after)
        if snap is None:
            return await _close(sock, 1008)
        await sock.send_text(db.dumps({"v": 1, "seq": after, "ts": db.now(), "type": "snapshot", "data": snap}))
        for ev in backlog:
            await sock.send_text(db.dumps(ev))
            after = ev["seq"]
        gone = asyncio.create_task(_until_closed(sock))
        try:
            while True:
                get = asyncio.create_task(q.get())
                await asyncio.wait({get, gone}, timeout=20, return_when=asyncio.FIRST_COMPLETED)
                if gone.done():
                    get.cancel()
                    return
                if not get.done():
                    get.cancel()
                    await sock.send_text('{"v":1,"type":"ping"}')
                    continue
                ev = get.result()
                if ev is None:
                    return await _close(sock, 1013)
                if ev["seq"] > after:
                    after = ev["seq"]
                    await sock.send_text(db.dumps(ev))
        finally:
            gone.cancel()
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        hub.unsubscribe(scan_id, q)


async def _until_closed(sock: WebSocket) -> None:
    try:
        while True:
            await sock.receive_text()
    except (WebSocketDisconnect, RuntimeError):
        pass


async def _close(sock: WebSocket, code: int) -> None:
    try:
        await sock.close(code)
    except RuntimeError:
        pass


def _load(scan_id: str, after: int):
    with db.open_db() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            return None, []
        return scan_json(conn, row), events_after(conn, scan_id, after)
