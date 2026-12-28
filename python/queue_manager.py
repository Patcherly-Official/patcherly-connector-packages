"""
Queue Manager for Python Agent
Handles robust queue operations with file locking, corruption handling, and retry logic.
"""

import json
import logging
import time
import fcntl
import os
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Optional

MAX_QUEUE_SIZE = 1000
# Longest wait between two tries of the same item.
MAX_RETRY_WAIT_SECONDS = 300
# A report that could not be delivered for this long goes to the dead letter queue.
GIVE_UP_AFTER_SECONDS = 3 * 24 * 3600
# Besides every 5xx: the API asks us to come back later (or to renew the token first).
RETRY_STATUSES = frozenset({401, 408, 423, 425, 429})


def classify_ingest_status(status: int) -> str:
    """Queue outcome for an ingest response status."""
    if 200 <= status < 300:
        return 'success'
    if status == 409:
        return 'duplicate'
    if status >= 500 or status in RETRY_STATUSES:
        return 'server_error'
    return 'client_error'


def schedule_retry(payload: dict, now: float) -> Optional[dict]:
    """Payload for the next try, or ``None`` when it is time to give up."""
    first_failed_at = payload.get('_first_failed_at') or now
    if now - first_failed_at >= GIVE_UP_AFTER_SECONDS:
        return None
    retries = payload.get('_retry_count', 0)
    return {
        **payload,
        '_first_failed_at': first_failed_at,
        '_retry_count': retries + 1,
        '_next_retry_at': now + min(MAX_RETRY_WAIT_SECONDS, 2 ** min(retries, 20)),
    }


class QueueManager:
    """Manages robust queue operations with file locking and retry logic."""
    
    def __init__(self, queue_path: Path):
        env_roots = (os.getenv("PATCHERLY_TARGET_ROOTS") or "")
        roots = [r.strip() for r in env_roots.split(os.pathsep) if r.strip()]
        roots.append(os.getcwd())
        self.allowed_roots = []
        for root in roots:
            resolved = Path(root).resolve()
            if resolved not in self.allowed_roots:
                self.allowed_roots.append(resolved)

        self.queue_path = Path(queue_path).resolve()
        if not self._is_path_within_allowed_roots(self.queue_path):
            raise ValueError(f"Queue path is outside allowed roots: {self.queue_path}")
        self.lock_path = self.queue_path.parent / f"{self.queue_path.name}.lock"
        self.dlq_path = self.queue_path.parent / f"{self.queue_path.stem}.dlq.jsonl"
        
        # Security: Ensure queue files have restrictive permissions (600 = owner read/write only)
        self._ensure_queue_file_permissions()

    def _is_path_within_allowed_roots(self, candidate_path: Path) -> bool:
        resolved = Path(candidate_path).resolve()
        for root in self.allowed_roots:
            if resolved == root or root in resolved.parents:
                return True
        return False
    
    @contextmanager
    def _locked(self):
        """Hold the queue file. Never during network calls: they can take minutes."""
        with open(self.lock_path, 'w') as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            yield

    def _read_lines(self) -> list[str]:
        if not self.queue_path.exists():
            return []
        content = self.queue_path.read_bytes().decode('utf-8', errors='ignore')
        return [line for line in content.split('\n') if line.strip()]

    def _write_lines(self, lines: list[str]) -> None:
        """Replace the queue file in one step, so that a crash never leaves half of it."""
        if not lines:
            self.queue_path.unlink(missing_ok=True)
            return
        temp_path = self.queue_path.parent / f"{self.queue_path.name}.tmp"
        with open(os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines) + '\n')
        os.replace(temp_path, self.queue_path)

    def _ensure_queue_file_permissions(self):
        """Ensure queue files have restrictive permissions (600 = owner read/write only)."""
        try:
            # Set permissions on queue file if it exists
            if self.queue_path.exists():
                os.chmod(self.queue_path, 0o600)
            # Set permissions on lock file if it exists
            if self.lock_path.exists():
                os.chmod(self.lock_path, 0o600)
            # Set permissions on DLQ file if it exists
            if self.dlq_path.exists():
                os.chmod(self.dlq_path, 0o600)
        except Exception as e:
            logging.debug(f"Could not set queue file permissions: {e}")
    
    def enqueue(self, payload: dict) -> None:
        """Add an ingest payload to the queue; the oldest entries make room when it is full."""
        if not payload.get("idempotency_key"):
            payload = {**payload, "idempotency_key": str(uuid.uuid4())}
        line = json.dumps(payload)
        try:
            with self._locked():
                lines = self._read_lines() + [line]
                evicted, lines = lines[:-MAX_QUEUE_SIZE], lines[-MAX_QUEUE_SIZE:]
                if evicted:
                    self._move_to_dlq("\n".join(evicted))
                    logging.error(
                        f"Queue full ({MAX_QUEUE_SIZE} entries), moved {len(evicted)} entries to dead letter queue."
                    )
                elif len(lines) >= int(MAX_QUEUE_SIZE * 0.8):
                    logging.warning(f"Queue size approaching limit: {len(lines)}/{MAX_QUEUE_SIZE}.")
                self._write_lines(lines)
        except OSError as e:
            logging.error(f"Failed writing queue file, moving to dead letter queue: {e}")
            self._move_to_dlq(line)

    async def drain_queue(self, process_item: Callable) -> None:
        """
        Send the queued items that are due, with exponential backoff between tries.

        Args:
            process_item: Async function that processes a payload and returns:
                - True/'success': Item processed successfully
                - 'duplicate': Item is duplicate, skip
                - 'server_error': Server error, retry with backoff
                - 'client_error': Client error, move to DLQ
        """
        if not self.queue_path.exists():
            return
        try:
            with self._locked():
                lines = self._read_lines()
            # What becomes of each line that was tried: the line for the next try, or None.
            tried: dict[str, Optional[str]] = {}
            now = time.time()
            for line in lines:
                try:
                    payload = json.loads(line)
                    if payload.get('_next_retry_at', 0) > now:
                        continue
                except (ValueError, AttributeError):
                    logging.warning("Skipping corrupted queue line")
                    tried[line] = None
                    continue
                try:
                    result = await process_item(payload)
                except Exception as e:
                    logging.warning(f"Error draining queue item: {e}, will retry")
                    result = 'server_error'
                retry = schedule_retry(payload, now) if result == 'server_error' else None
                tried[line] = json.dumps(retry) if retry else None
                if not retry and result is not True and result not in ('success', 'duplicate'):
                    logging.warning("Queue item cannot be delivered, moving to dead letter queue")
                    self._move_to_dlq(line)
            if tried:
                with self._locked():
                    # Read again: errors may have been queued meanwhile.
                    kept = [tried.get(line, line) for line in self._read_lines()]
                    self._write_lines([line for line in kept if line])
        except OSError as e:
            logging.error(f"Error during queue drain: {e}")

    def _move_to_dlq(self, data: str) -> None:
        """Move data to dead letter queue."""
        try:
            with open(self.dlq_path, 'a', encoding='utf-8') as dlq:
                dlq.write(data + "\n")
            # Security: Set restrictive permissions after writing
            try:
                os.chmod(self.dlq_path, 0o600)
            except Exception:
                pass  # May not have permission to chmod
        except Exception as e:
            logging.error(f"Cannot write to dead letter queue: {e}")
    
    def get_stats(self) -> dict:
        """
        Get queue statistics for monitoring.
        Returns queue size, DLQ size, and paths for observability systems.
        """
        stats = {
            'queue_size': 0,
            'dlq_size': 0,
            'queue_path': str(self.queue_path),
            'dlq_path': str(self.dlq_path),
            'max_queue_size': MAX_QUEUE_SIZE,
            'queue_utilization_percent': 0.0
        }
        
        # Count queue size
        if self.queue_path.exists():
            try:
                stats['queue_size'] = len(self._read_lines())
                stats['queue_utilization_percent'] = (stats['queue_size'] / MAX_QUEUE_SIZE) * 100.0
            except Exception as e:
                logging.debug(f"Could not read queue file for stats: {e}")
        
        # Count DLQ size
        if self.dlq_path.exists():
            try:
                content = self.dlq_path.read_text(encoding='utf-8')
                dlq_lines = [line for line in content.splitlines() if line.strip()]
                stats['dlq_size'] = len(dlq_lines)
            except Exception as e:
                logging.debug(f"Could not read DLQ file for stats: {e}")
        
        return stats

