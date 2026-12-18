"""Thread-safe Server-Sent Events (SSE) live fan-out hub with Redis Pub/Sub cross-worker bridge."""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from backend.distributed import get_redis_client

logger = logging.getLogger("snoc_events")
SSE_REDIS_CHANNEL = "snoc:sse:events"


class EventHub:
    """In-process SSE pub/sub hub optionally bridged via Redis Pub/Sub across multi-worker / watchdog processes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.Queue[dict[str, Any]], asyncio.AbstractEventLoop, str]] = []
        self._instance_id = uuid.uuid4().hex[:10]
        self._stop_event = threading.Event()
        self._listener_thread: threading.Thread | None = None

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

    def _deliver_local(self, event: dict[str, Any]) -> int:
        site_code = str(event.get("site_code", "ALL"))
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

    def handle_redis_message(self, raw_payload: str) -> int:
        """Process a serialized Redis Pub/Sub SSE frame originating from another worker/container."""
        try:
            envelope = json.loads(raw_payload)
        except (TypeError, ValueError):
            return 0
        if not isinstance(envelope, dict):
            return 0
        if envelope.get("origin") == self._instance_id:
            return 0
        event = envelope.get("event")
        if not isinstance(event, dict):
            return 0
        return self._deliver_local(event)

    def start_redis_listener(self) -> None:
        """Start background Redis Pub/Sub listener when SNOC_REDIS_URL is configured."""
        if self._listener_thread and self._listener_thread.is_alive():
            return
        client = get_redis_client()
        if client is None or not hasattr(client, "pubsub"):
            return
        self._stop_event.clear()

        def _worker() -> None:
            pubsub = None
            try:
                pubsub = client.pubsub(ignore_subscribe_messages=True)
                pubsub.subscribe(SSE_REDIS_CHANNEL)
                while not self._stop_event.is_set():
                    msg = pubsub.get_message(timeout=1.0)
                    if msg and msg.get("type") == "message":
                        data = msg.get("data")
                        if isinstance(data, bytes):
                            data = data.decode("utf-8", errors="replace")
                        if isinstance(data, str):
                            self.handle_redis_message(data)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Redis SSE Pub/Sub listener stopped: %s", exc)
            finally:
                if pubsub is not None:
                    try:
                        pubsub.close()
                    except Exception:  # noqa: BLE001
                        pass

        self._listener_thread = threading.Thread(target=_worker, name="snoc-sse-redis", daemon=True)
        self._listener_thread.start()

    def stop_redis_listener(self) -> None:
        self._stop_event.set()
        if self._listener_thread and self._listener_thread.is_alive():
            self._listener_thread.join(timeout=2.0)

    def publish(self, event_type: str, site_code: str, data: dict[str, Any]) -> int:
        """Broadcast event to local subscribers and relay across workers via Redis Pub/Sub if available."""
        event = {
            "type": event_type,
            "site_code": site_code,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }
        delivered = self._deliver_local(event)
        client = get_redis_client()
        if client is not None and hasattr(client, "publish"):
            try:
                envelope = json.dumps({"origin": self._instance_id, "event": event}, ensure_ascii=False)
                client.publish(SSE_REDIS_CHANNEL, envelope)
            except Exception:  # noqa: BLE001
                pass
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
