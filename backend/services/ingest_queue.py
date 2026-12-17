"""Asynchronous Alert Ingestion Queue (Redis Streams with bounded in-memory deque fallback)."""

from __future__ import annotations

import json
import logging
import threading
import uuid
from collections import deque
from typing import Any

from sqlalchemy.orm import Session

from backend.distributed import get_redis_client
from backend.schemas import WebhookAlertIn

logger = logging.getLogger("snoc_ingest_queue")

REDIS_STREAM_KEY = "snoc:ingest:alerts"
_LOCAL_QUEUE: deque[dict[str, Any]] = deque(maxlen=2000)
_LOCAL_QUEUE_LOCK = threading.Lock()


def get_queue_depth() -> int:
    """Return current pending item count in Redis Stream or local fallback queue."""
    client = get_redis_client()
    if client is not None:
        try:
            return int(client.xlen(REDIS_STREAM_KEY))
        except Exception:  # noqa: BLE001
            pass
    with _LOCAL_QUEUE_LOCK:
        return len(_LOCAL_QUEUE)


def enqueue_alert_payload(payload_dict: dict[str, Any], source_label: str = "webhook") -> dict[str, Any]:
    """Push normalized or raw webhook payload into Redis Stream or bounded local queue."""
    envelope = {
        "queue_id": f"Q-{uuid.uuid4().hex[:10]}",
        "source": source_label,
        "payload": payload_dict,
    }
    client = get_redis_client()
    if client is not None:
        try:
            stream_id = client.xadd(
                REDIS_STREAM_KEY,
                {"data": json.dumps(envelope, ensure_ascii=False)},
                maxlen=5000,
                approximate=True,
            )
            depth = int(client.xlen(REDIS_STREAM_KEY))
            return {
                "queued": True,
                "queue_id": str(stream_id),
                "backend": "redis_stream",
                "queue_depth": depth,
            }
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis stream xadd gagal (%s), fallback ke antrean memori lokal.", exc)

    with _LOCAL_QUEUE_LOCK:
        _LOCAL_QUEUE.append(envelope)
        depth = len(_LOCAL_QUEUE)
    return {
        "queued": True,
        "queue_id": envelope["queue_id"],
        "backend": "local_memory",
        "queue_depth": depth,
    }


def _pop_batch(max_items: int) -> list[dict[str, Any]]:
    client = get_redis_client()
    if client is not None:
        try:
            entries = client.xrange(REDIS_STREAM_KEY, min="-", max="+", count=max_items)
            batch: list[dict[str, Any]] = []
            ids_to_del: list[str] = []
            for entry_id, fields in entries:
                ids_to_del.append(str(entry_id))
                raw_data = fields.get("data") if isinstance(fields, dict) else None
                if raw_data:
                    batch.append(json.loads(raw_data))
            if ids_to_del:
                client.xdel(REDIS_STREAM_KEY, *ids_to_del)
            return batch
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis stream xrange/xdel gagal (%s), baca antrean memori lokal.", exc)

    items: list[dict[str, Any]] = []
    with _LOCAL_QUEUE_LOCK:
        while _LOCAL_QUEUE and len(items) < max_items:
            items.append(_LOCAL_QUEUE.popleft())
    return items


def drain_ingest_queue(db: Session, max_items: int = 100, request_id: str = "queue-drain") -> dict[str, Any]:
    """Dequeue and process buffered alerts through the SNOC engine cleanly."""
    from backend.services.snoc_engine import ingest_alert

    batch = _pop_batch(max_items)
    processed = 0
    failed = 0
    tickets: list[str] = []

    for item in batch:
        try:
            alert_in = WebhookAlertIn.model_validate(item["payload"])
            res = ingest_alert(
                db,
                alert_in,
                request_id=request_id,
                actor_email=f"async-queue-{item.get('source', 'webhook')}@transcosmos.local",
            )
            processed += 1
            if res.get("ticket_code"):
                tickets.append(res["ticket_code"])
        except Exception as exc:  # noqa: BLE001
            failed += 1
            logger.warning("Item antrean alert gagal diproses: %s", exc)

    return {
        "processed": processed,
        "failed": failed,
        "remaining": get_queue_depth(),
        "tickets": tickets,
    }


def clear_local_queue_for_test() -> None:
    with _LOCAL_QUEUE_LOCK:
        _LOCAL_QUEUE.clear()
