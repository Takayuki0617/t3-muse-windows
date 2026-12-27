import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import notify_poll


def snapshot(threads=None, pending=None, observed="2026-12-27T05:30:00Z"):
    return {
        "observed_at": observed,
        "threads": threads or [],
        "pending": pending or [],
        "read_token": {"kind": "read", "expires_at": "2027-02-01T00:00:00Z"},
        "operate_token": {"kind": "operate", "expires_at": "2027-02-01T00:00:00Z"},
    }


def thread(status="running", run_id="r1", updated="2026-12-27T05:29:00Z"):
    return {
        "thread_id": "t1",
        "title": "Work",
        "project_title": "example-project",
        "provider": "claudeAgent",
        "session_status": status,
        "run_id": run_id,
        "run_ordinal": 1,
        "updated_at": updated,
    }


class SshCommandTests(unittest.TestCase):
    def test_ssh_command_uses_environment_configuration(self):
        command = notify_poll.ssh_command(
            {
                "T3WIN_SSH_CONFIG": "/tmp/ssh-config",
                "T3WIN_SSH_HOST": "windows-host",
                "T3WIN_REMOTE_PYTHON": "py",
                "T3WIN_REMOTE_SCRIPT": "tools/t3win.py",
            }
        )
        self.assertEqual(
            command,
            [
                "ssh",
                "-F",
                "/tmp/ssh-config",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "windows-host",
                "py",
                "tools/t3win.py",
                "events",
            ],
        )


class DiffTests(unittest.TestCase):
    def test_running_to_completed_once(self):
        previous = notify_poll.snapshot_state(snapshot([thread()]))
        current = snapshot([thread("completed", updated="2026-12-27T05:31:00Z")])
        events = notify_poll.diff_events(previous, current)
        self.assertEqual([e["type"] for e in events], ["thread_completed"])
        next_previous = notify_poll.snapshot_state(current, previous)
        self.assertEqual(notify_poll.diff_events(next_previous, current), [])

    def test_new_run_completed_between_polls(self):
        previous = notify_poll.snapshot_state(snapshot([thread("completed", "r1")]))
        current = snapshot([thread("completed", "r2", "2026-12-27T05:31:00Z")])
        events = notify_poll.diff_events(previous, current)
        self.assertEqual(events[0]["run_id"], "r2")

    def test_historical_new_thread_not_reported(self):
        previous = notify_poll.snapshot_state(snapshot())
        current = snapshot([thread("completed", updated="2026-12-27T05:00:00Z")])
        self.assertEqual(notify_poll.diff_events(previous, current), [])

    def test_pending_new_and_resolved(self):
        item = {
            "request_id": "req1",
            "thread_id": "t1",
            "thread_title": "Work",
            "kind": "approval",
            "provider_kind": "command",
            "summary": "Run?",
            "choices": [{"answer": "approve"}, {"answer": "deny"}],
        }
        previous = notify_poll.snapshot_state(snapshot())
        current = snapshot(pending=[item])
        self.assertEqual(
            [e["type"] for e in notify_poll.diff_events(previous, current)],
            ["pending_new"],
        )
        previous = notify_poll.snapshot_state(current, previous)
        self.assertEqual(
            [e["type"] for e in notify_poll.diff_events(previous, snapshot())],
            ["pending_resolved"],
        )

    def test_token_expiry_within_seven_days(self):
        previous = notify_poll.snapshot_state(snapshot())
        current = snapshot(observed="2027-01-26T00:00:00Z")
        events = notify_poll.diff_events(previous, current)
        self.assertEqual([e["type"] for e in events], ["token_expiring", "token_expiring"])


if __name__ == "__main__":
    unittest.main()
