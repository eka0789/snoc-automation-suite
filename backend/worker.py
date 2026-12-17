"""Dedicated autonomous SNOC Watchdog worker process with distributed lock & graceful shutdown."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
import uuid

from backend.config import get_settings
from backend.database import SessionLocal, init_db
from backend.distributed import DistributedLock
from backend.services.ingest_queue import drain_ingest_queue
from backend.services.watchdog_service import run_watchdog_cycle

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [snoc-worker] %(message)s")
logger = logging.getLogger("snoc_worker")

_STOP_REQUESTED = False


def _handle_signal(signum, _frame) -> None:
    global _STOP_REQUESTED
    logger.info("Menerima sinyal %s, menghentikan worker SNOC Watchdog secara aman...", signum)
    _STOP_REQUESTED = True


def execute_locked_watchdog_pass(lock_ttl_seconds: int = 55) -> dict:
    """Run one watchdog cycle protected by a distributed mutex so multiple replicas never double-fire."""
    req_id = f"worker-{uuid.uuid4().hex[:8]}"
    with DistributedLock("snoc:watchdog:lock", ttl_seconds=max(lock_ttl_seconds, 15)) as lock:
        if not lock.acquired:
            logger.info("Melewati siklus watchdog karena lock sedang dipegang worker lain.")
            return {"status": "skipped_lock_busy", "request_id": req_id}

        db = SessionLocal()
        try:
            q_res = drain_ingest_queue(db, max_items=100, request_id=req_id)
            summary = run_watchdog_cycle(db, request_id=req_id)
            return {"status": "executed", "request_id": req_id, "queue_drained": q_res["processed"], **summary}
        finally:
            db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SNOC-Flow Standalone Watchdog Worker")
    parser.add_argument("--once", action="store_true", help="Jalankan tepat satu siklus watchdog lalu keluar")
    args = parser.parse_args(argv)

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    settings = get_settings()
    init_db()
    interval = max(settings.snoc_watchdog_interval_seconds, 15)

    if args.once:
        result = execute_locked_watchdog_pass(lock_ttl_seconds=max(interval - 5, 15))
        print(json.dumps(result, ensure_ascii=False))
        return 0

    logger.info("Memulai worker Watchdog SNOC (interval=%ss, mode=%s)", interval, settings.snoc_execution_mode)
    while not _STOP_REQUESTED:
        try:
            result = execute_locked_watchdog_pass(lock_ttl_seconds=max(interval - 5, 15))
            if result.get("status") == "executed":
                logger.info("Siklus watchdog selesai: %s", json.dumps(result, ensure_ascii=False))
        except Exception as exc:  # noqa: BLE001
            logger.exception("Kesalahan pada siklus watchdog worker: %s", exc)

        # Sleep in short increments so SIGTERM exits promptly
        for _ in range(interval):
            if _STOP_REQUESTED:
                break
            time.sleep(1)

    logger.info("Worker SNOC Watchdog berhenti dengan aman.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
