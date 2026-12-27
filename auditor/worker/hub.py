"""Phát sự kiện tới các trình duyệt đang xem."""
import asyncio


class Hub:
    def __init__(self):
        self.loop: asyncio.AbstractEventLoop | None = None
        self.subs: dict[str, set[asyncio.Queue]] = {}

    def subscribe(self, scan_id: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=2000)
        self.subs.setdefault(scan_id, set()).add(q)
        return q

    def unsubscribe(self, scan_id: str, q: asyncio.Queue) -> None:
        group = self.subs.get(scan_id, set())
        group.discard(q)
        if not group:
            self.subs.pop(scan_id, None)

    def publish(self, scan_id: str, msg: dict) -> None:
        """Gọi được từ mọi luồng."""
        if self.loop and not self.loop.is_closed():
            self.loop.call_soon_threadsafe(self._push, scan_id, msg)

    def _push(self, scan_id: str, msg: dict) -> None:
        for q in list(self.subs.get(scan_id, ())):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                # người xem quá chậm: đóng để trình duyệt nối lại và lấy bù theo seq
                self.unsubscribe(scan_id, q)
                q.get_nowait()
                q.put_nowait(None)


hub = Hub()
