"""Unit tests for lib/history_summary.py (log history summary grouping)."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

project_root = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(project_root / "connectors" / "python"))

from lib.history_summary import group_history_events, parse_history_event, read_log_tail  # noqa: E402

NOW = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S,000")


def test_parses_python_node_and_php_lines():
    py = parse_history_event(
        "Traceback (most recent call last):\n"
        '  File "/app/shop/cart.py", line 12, in total\n'
        "    return shop_total(items)\n"
        "NameError: name 'shop_total' is not defined\n"
    )
    assert py["level"] == "error"
    assert py["message"] == "NameError: name 'shop_total' is not defined"
    assert py["file"] == "/app/shop/cart.py" and py["line"] == 12

    logged = parse_history_event(f"{_iso(NOW)} ERROR RuntimeError: invalid zone")
    assert logged["level"] == "error" and logged["message"] == "RuntimeError: invalid zone"
    assert logged["ts"] == NOW.timestamp()

    php = parse_history_event("[07-Dec-2026 09:00:00 UTC] PHP Fatal error:  Out of memory in /var/www/app/q.php on line 210")
    assert php["level"] == "fatal" and php["message"] == "Out of memory" and php["line"] == 210

    assert parse_history_event("WARNING:root:disk almost full")["level"] == "warning"
    assert parse_history_event("[error] upstream timed out")["level"] == "error"
    assert parse_history_event("Starting server on :8000") is None


def test_groups_within_window():
    fatal = "CRITICAL worker crashed\n"
    events = [
        f"{_iso(NOW - timedelta(days=2))} WARNING slow query",
        f"{_iso(NOW - timedelta(hours=1))} {fatal}",
        f"{_iso(NOW - timedelta(hours=2))} {fatal}",
        f"{_iso(NOW - timedelta(days=40))} ERROR too old",
    ]
    groups = group_history_events(events, (NOW - timedelta(days=30)).timestamp())
    assert [g["level"] for g in groups] == ["fatal", "warning"]
    assert groups[0]["count"] == 2
    assert groups[0]["first_seen"] < groups[0]["last_seen"]
    assert len(group_history_events([f"{_iso(NOW)} ERROR a", f"{_iso(NOW)} ERROR b"], 0, 1)) == 1


def test_reads_tail_without_partial_line(tmp_path):
    log = tmp_path / "app.log"
    log.write_text("first line\nERROR second\nERROR third\n")
    assert read_log_tail(str(log), 25) == "ERROR third\n"
    assert read_log_tail(str(log), 1000).startswith("first line")
    assert read_log_tail(str(tmp_path / "missing.log"), 100) == ""


if __name__ == "__main__":  # CI runs each file as a script
    import pytest

    raise SystemExit(pytest.main([__file__, "-q"]))
