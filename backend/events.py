"""Thread-safe Server-Sent Events (SSE) live fan-out hub with strict site isolation."""

from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime, timezone
from typing import Any


class EventHub:
    """In-process pub/sub hub streaming live operational updates to authenticated dashboard tabs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.Queue[dict[str, Any]], asyncio.AbstractEventLoop, str]] = []

    def subscribe(self, site_scope: str) -> tuple[asyncio.Queue[dict[str, Any]], asyncio.AbstractEventLoop]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=50)
        with self._lock:
            self._subscribers.append((q, loop, site_scope))
        return q, loop

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers = [sub for sub in self._subscribers if sub[0] is not queue]

    @staticmethod
    def _enqueue_bounded(q: asyncio.Queue[dict[str, Any]], event: dict[str, Any]) -> None:
        if q.full():
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            pass

    def publish(self, event_type: str, site_code: str, data: dict[str, Any]) -> int:
        """Broadcast event only to authorized site subscribers (ALL or matching site_code)."""
        event = {
            "type": event_type,
            "site_code": site_code,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }
        delivered = 0
        with self._lock:
            targets = list(self._subscribers)
        for q, loop, scope in targets:
            if scope != "ALL" and site_code != "ALL" and scope != site_code:
                continue
            try:
                if loop.is_closed():
                    continue
                loop.call_soon_threadsafe(self._enqueue_bounded, q, event)
                delivered += 1
            except RuntimeError:
                continue
        return delivered

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)


event_hub = EventHub()


def publish_event(event_type: str, site_code: str, data: dict[str, Any]) -> int:
    """Publish a live SNOC event safely without breaking caller transactions."""
    try:
        return event_hub.publish(event_type, site_code, data)
    except Exception:  # noqa: BLE001
        return 0


def format_sse_frame(event_name: str, payload: dict[str, Any]) -> str:
    """Format an SSE text/event-stream message frame."""
    return f"event: {event_name}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"
