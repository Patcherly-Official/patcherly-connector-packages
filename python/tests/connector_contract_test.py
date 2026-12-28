#!/usr/bin/env python3
"""Shared connector contract (tests/fixtures/connector_contract.json), same cases as the
Node, PHP and WordPress connectors.

Run (CI):  python connectors/python/tests/connector_contract_test.py
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

_CONNECTOR_DIR = Path(__file__).resolve().parent.parent
if str(_CONNECTOR_DIR) not in sys.path:
    sys.path.insert(0, str(_CONNECTOR_DIR))

CONTRACT = json.loads(
    (_CONNECTOR_DIR.parents[1] / "tests" / "fixtures" / "connector_contract.json").read_text(encoding="utf-8")
)
TMP = Path(tempfile.mkdtemp(prefix="patcherly-contract-")).resolve()
os.environ["PATCHERLY_TARGET_ROOTS"] = str(TMP)

from lib.error_event_extract import extract_error_events  # noqa: E402
from lib.file_context_reader import extract_source_location, read_file_context_excerpt  # noqa: E402
from lib.ingest_severity import should_skip_log_line_for_ingest  # noqa: E402
from patch_applicator import PatchApplicator  # noqa: E402
from queue_manager import QueueManager, classify_ingest_status  # noqa: E402


def test_excerpts():
    for case in CONTRACT["excerpts"]:
        file = TMP / "excerpt.txt"
        file.write_text("\n".join(case["lines"]), encoding="utf-8")
        out = read_file_context_excerpt(str(file), case["line_number"], case["context_lines"])
        for key in ("start_line", "end_line", "redacted_ranges"):
            assert out[key] == case[key], f"{case['name']} {key}: {out[key]}"
        for secret in case["secrets"]:
            assert secret not in out["content"], f"{case['name']}: {secret}"


def test_log_events():
    for case in CONTRACT["log_events"]:
        events, leftover = extract_error_events([f"{line}\n" for line in case["lines"]])
        assert not leftover, f"{case['name']}: {leftover}"
        assert len(events) == len(case["events"]), f"{case['name']}: {events}"
        for event, expected in zip(events, case["events"]):
            assert extract_source_location(event) == (expected["path"], expected["line"]), f"{case['name']}: {event}"
            for text in expected["contains"]:
                assert text in event, f"{case['name']}: {event}"
            assert not should_skip_log_line_for_ingest(event), f"{case['name']}: dropped as noise"


def test_errors_queued_during_a_drain_are_kept():
    queue = QueueManager(TMP / "busy.jsonl")
    queue.enqueue({"log_line": "first"})
    seen = []

    async def process(payload):
        seen.append(payload["log_line"])
        if payload["log_line"] == "first":
            queue.enqueue({"log_line": "second"})
        return True

    asyncio.run(queue.drain_queue(process))
    asyncio.run(queue.drain_queue(process))
    assert seen == ["first", "second"]
    assert not queue.queue_path.exists()


def test_ingest_status_outcomes():
    for status, outcome in CONTRACT["ingest_status_outcomes"].items():
        assert classify_ingest_status(int(status)) == outcome, status


def test_undelivered_items_are_kept_through_an_outage_then_given_up():
    rules = CONTRACT["queue_retry"]
    path = TMP / "queue.jsonl"
    queue = QueueManager(path)
    queue.enqueue({"log_line": "boom"})

    def rewrite(**change):
        path.write_text(json.dumps({**json.loads(path.read_text()), **change}))

    async def offline(_payload):
        raise ConnectionError("offline")

    async def unavailable(_payload):
        return "server_error"

    for i in range(rules["failed_tries_kept"]):
        asyncio.run(queue.drain_queue(offline if i % 2 else unavailable))
        assert json.loads(path.read_text())["_next_retry_at"] - time.time() <= rules["max_wait_seconds"]
        rewrite(_next_retry_at=0)
    rewrite(_first_failed_at=time.time() - rules["give_up_after_seconds"])
    asyncio.run(queue.drain_queue(unavailable))
    assert not path.exists()
    assert "boom" in (TMP / "queue.dlq.jsonl").read_text()


def test_patches():
    for case in CONTRACT["patches"]:
        file = TMP / "f.txt"
        file.write_bytes(case["original"].encode())
        applicator = PatchApplicator()
        ok, message, _, reason = applicator.apply_patch(applicator.parse_patch(case["patch"])[0], file)
        assert reason == case.get("reason"), f"{case['name']}: {message}"
        assert ok == ("reason" not in case), f"{case['name']}: {message}"
        assert ("already applied" in message) == case.get("already_applied", False), f"{case['name']}: {message}"
        assert file.read_bytes().decode() == case["expected"], case["name"]
        if not case.get("unproven_retry"):
            applicator.apply_patch(applicator.parse_patch(case["patch"])[0], file)
            assert file.read_bytes().decode() == case["expected"], f"applied twice: {case['name']}"


if __name__ == "__main__":
    failures = 0
    for name, fn in list(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print(f"OK {name}")
        except Exception as exc:  # noqa: BLE001 - script runner
            failures += 1
            print(f"FAIL {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print("OK connector_contract_test.py")
