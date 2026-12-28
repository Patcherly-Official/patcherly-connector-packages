#!/usr/bin/env python3
"""
agent_flow_test.py

How the running agent reads logs, queues, applies and rolls back. The API is replaced by
``FakeSession``; everything else is the real agent. Same cases as
connectors/nodejs/test/agent_flow.test.js.

Run:  python connectors/python/tests/agent_flow_test.py
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import fcntl  # noqa: F401
except ImportError:
    print("SKIP agent_flow_test.py: needs Unix")
    sys.exit(0)

_CONNECTOR_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_CONNECTOR_DIR))
os.environ["PATCHERLY_AGENT_NOAUTORUN"] = "1"

import httpx  # noqa: E402

from patcherly_agent import PatcherlyAgent  # noqa: E402

TRACE = (
    'Traceback (most recent call last):\n'
    '  File "/app/shop/cart.py", line 5, in total\n'
    "    return sum(cart['items'])\n"
    "KeyError: 'items'\n"
)


class FakeSession:
    """Answers per path ending; records every request."""

    def __init__(self, answers):
        self.answers, self.requests = answers, []

    async def _send(self, method, url, body=None):
        self.requests.append((method, url, json.loads(body) if body else None))
        for ending, answer in self.answers.items():
            if url.split("?")[0].endswith(ending):
                answer = answer() if callable(answer) else answer
                if isinstance(answer, Exception):
                    raise answer
                return httpx.Response(answer[0], json=answer[1], request=httpx.Request(method, url))
        return httpx.Response(404, json={}, request=httpx.Request(method, url))

    async def get(self, url, **_kw):
        return await self._send("GET", url)

    async def post(self, url, data=None, content=None, **_kw):
        return await self._send("POST", url, data or content)

    def bodies(self, ending):
        return [body for _m, url, body in self.requests if url.split("?")[0].endswith(ending)]


class AgentFlowTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.site = self.root / "site"
        self.site.mkdir()
        self.log = self.root / "error.log"
        os.environ["PATCHERLY_BACKUP_ROOT"] = str(self.root / "backups")
        os.environ["PATCHERLY_TARGET_ROOTS"] = os.pathsep.join([str(self.site), str(self.root)])
        os.environ["PATCHERLY_QUEUE_PATH"] = str(self.root / "queue.jsonl")
        self.agent = PatcherlyAgent(log_file=str(self.log))
        self.agent.log_paths = [str(self.log)]
        self.agent.tenant_id, self.agent.target_id = "1", "2"
        self.agent._sign_request = lambda *a, **k: {}
        self.agent._ensure_fresh_oauth = lambda: None
        self.agent._verify_response_hmac = lambda *a: True
        self.agent.exclude_paths_cache_time = 9e12
        self.agent._is_protection_mode_standby = lambda: False

    async def asyncTearDown(self):
        self.tmp.cleanup()

    def api(self, **answers):
        self.agent.session = FakeSession({key.replace("__", "/").replace("_", "-"): value for key, value in answers.items()})
        return self.agent.session

    async def poll(self):
        """One look at the log: the errors found."""
        found = []

        async def collect(event):
            found.append(event)

        self.agent.process_error = collect
        await self.agent.monitor_logs()
        return found

    async def settle(self):
        while self.agent._pipeline_tasks:
            await asyncio.gather(*self.agent._pipeline_tasks)

    async def test_only_new_lines_are_read(self):
        self.log.write_text(TRACE)
        self.assertEqual(await self.poll(), [])  # what was there before the agent
        with self.log.open("a") as f:
            f.write(TRACE)
        self.assertEqual(await self.poll(), [TRACE])
        os.utime(self.log, (9e8, 2e9))
        self.assertEqual(await self.poll(), [], "touching the log is not a new error")

    async def test_a_line_that_is_still_being_written_waits(self):
        self.log.write_text("start\n")
        await self.poll()
        with self.log.open("a") as f:
            f.write(TRACE[:-9])
            f.flush()
            self.assertEqual(await self.poll(), [])
            f.write(TRACE[-9:])
        self.assertEqual(await self.poll(), [TRACE])

    async def test_a_last_line_without_line_end_is_read_once_the_log_rests(self):
        self.log.write_text("start\n")
        await self.poll()
        with self.log.open("a") as f:
            f.write("2026-12-28 ERROR payment failed")
        self.assertEqual(await self.poll(), [])
        self.assertEqual(await self.poll(), ["2026-12-28 ERROR payment failed\n"])
        self.assertEqual(await self.poll(), [])

    async def test_a_new_file_in_place_of_the_log_is_read_from_its_start(self):
        self.log.write_text("start\n")
        await self.poll()
        self.log.write_text("another file, longer than the first\n" + TRACE)
        self.assertEqual(await self.poll(), [TRACE])
        self.log.write_text(TRACE)  # shorter
        self.assertEqual(await self.poll(), [TRACE])
        self.log.unlink()
        self.assertEqual(await self.poll(), [])
        self.log.write_text(TRACE)
        self.assertEqual(await self.poll(), [TRACE], "a log that appears is new from its first line")

    async def test_an_emptied_log_with_the_very_same_error_again_is_read(self):
        def at(second):
            step = '  File "/app/shop/steps.py", line 9, in step\n    run()\n'
            return f"2026-12-28 20:00:0{second} ERROR\n" + TRACE.replace("last):\n", "last):\n" + step * 12)

        self.log.write_text("")
        await self.poll()
        self.log.write_text(at(1))
        self.assertEqual(len(await self.poll()), 1)
        self.log.write_text(at(2))
        self.assertEqual(len(await self.poll()), 1)

    async def test_an_unreadable_log_does_not_stop_the_others(self):
        folder = self.root / "folder.log"
        folder.mkdir()
        self.agent.log_paths = [str(folder), str(self.log)]
        self.log.write_text("start\n")
        await self.poll()
        with self.log.open("a") as f:
            f.write(TRACE)
        self.assertEqual(await self.poll(), [TRACE])

    async def test_analysis_does_not_hold_the_log_monitor(self):
        file = self.site / "cart.py"
        file.write_text("x = 1\n")
        waiting = asyncio.Event()

        async def analyze(_error_id):
            await waiting.wait()
            return {"status": "analyzed"}

        self.agent._analyze_and_wait = analyze
        self.api(errors__ingest=(200, {"id": "e1", "status": "pending", "auto_analyze": True}))
        await asyncio.wait_for(self.agent.process_error(TRACE.replace("/app/shop/cart.py", str(file))), 5)
        self.assertEqual(len(self.agent._pipeline_tasks), 1)
        waiting.set()
        await self.settle()

    async def test_an_error_queued_while_the_api_was_down_is_analyzed_too(self):
        analyzed = []

        async def analyze(error_id):
            analyzed.append(error_id)
            return {"status": "analyzed"}

        self.agent._analyze_and_wait = analyze
        self.api(errors__ingest=httpx.ConnectError("down"))
        await self.agent.process_error(TRACE)
        self.api(errors__ingest=(200, {"id": "e1", "status": "pending", "auto_analyze": True}))
        await self.agent._drain_queue()
        await self.settle()
        self.assertEqual(analyzed, ["e1"])

    def patch(self):
        file = self.site / "cart.py"
        file.write_text("a = 1\nb = 2\n")
        return file, f"--- a/{file}\n+++ b/{file}\n@@ -1,2 +1,2 @@\n a = 1\n-b = 2\n+b = 3\n"

    async def test_a_fix_is_applied_once_when_poll_and_pipeline_meet(self):
        file, fix = self.patch()
        api = self.api(fix=(200, {"fix": fix, "dry_run": False}), fix__apply_result=(200, {}))
        await asyncio.gather(*(self.agent._apply_approved_fix_once("e1") for _ in range(2)))
        self.assertEqual(file.read_text(), "a = 1\nb = 3\n")
        self.assertEqual([b["success"] for b in api.bodies("fix/apply-result")], [True])

    async def test_a_lock_file_that_cannot_be_removed_does_not_fail_the_fix(self):
        file, fix = self.patch()
        api = self.api(fix=(200, {"fix": fix, "dry_run": False}), fix__apply_result=(200, {}))
        unlink = Path.unlink

        def refuse_locks(path, missing_ok=False):
            if path.suffix == ".lock":
                raise PermissionError(13, "Permission denied")
            unlink(path, missing_ok=missing_ok)

        with mock.patch.object(Path, "unlink", refuse_locks):
            await self.agent._apply_approved_fix_once("e1")
        self.assertEqual(file.read_text(), "a = 1\nb = 3\n")
        self.assertEqual([b["success"] for b in api.bodies("fix/apply-result")], [True])

    async def test_found_log_paths_are_sent_as_they_were_signed(self):
        signed, sent = [], []
        self.agent._sign_request = lambda _method, _path, body="": signed.append(body) or {}
        self.agent._discover_candidate_log_paths = lambda: [("/app/error.log", True, True, "known")]

        async def answer(request):
            sent.append(request.content.decode())
            return httpx.Response(200, json={})

        async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as self.agent.session:
            await self.agent._report_discovered_log_paths()
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent, signed)

    async def test_a_lost_report_keeps_the_backup_of_the_original_file(self):
        file, fix = self.patch()
        self.api(fix=(200, {"fix": fix, "dry_run": False}), fix__apply_result=httpx.ConnectError("down"))
        await self.agent._apply_approved_fix_once("e1")
        api = self.api(fix=(200, {"fix": fix, "dry_run": False}), fix__apply_result=(200, {}))
        await self.agent._apply_approved_fix_once("e1")
        report = api.bodies("fix/apply-result")[0]
        self.assertTrue(report["success"])
        api = self.api(fix__rollback=(200, {}))
        await self.agent._process_rolling_back_errors([{"id": "e1", "backup_path": report["backup_path"]}])
        self.assertEqual(file.read_text(), "a = 1\nb = 2\n")

    async def test_a_file_that_is_not_utf8_is_left_as_it_is(self):
        file, fix = self.patch()
        data = "a = 1\nb = 2\n# café\n".encode("latin-1")
        file.write_bytes(data)
        api = self.api(fix=(200, {"fix": fix, "dry_run": False}), fix__apply_result=(200, {}))
        await self.agent._apply_approved_fix_once("e1")
        self.assertFalse(api.bodies("fix/apply-result")[0]["success"])
        self.assertEqual(file.read_bytes(), data)

    async def test_the_same_error_can_be_rolled_back_again(self):
        file, fix = self.patch()
        api = self.api(fix=(200, {"fix": fix, "dry_run": False}), fix__apply_result=(200, {}), fix__rollback=(200, {}))
        for turn in (1, 2):
            await self.agent._apply_approved_fix_once("e1")
            self.assertEqual(file.read_text(), "a = 1\nb = 3\n")
            backup = api.bodies("fix/apply-result")[-1]["backup_path"]
            await self.agent._process_rolling_back_errors([{"id": "e1", "backup_path": backup}])
            self.assertEqual(file.read_text(), "a = 1\nb = 2\n")
            self.assertEqual([b["success"] for b in api.bodies("fix/rollback")], [True] * turn)
        await self.agent._process_rolling_back_errors([{"id": "e2", "backup_path": None}])
        self.assertFalse(api.bodies("fix/rollback")[-1]["success"])

    async def test_no_tests_is_not_a_failed_test(self):
        api = self.api(test__results=(200, {}))
        await self.agent._run_tests_and_report("e1")
        report = api.bodies("test/results")[0]
        self.assertEqual((report["passed"], report["failed"], report["skipped"]), (0, 0, 1))


if __name__ == "__main__":
    unittest.main()
