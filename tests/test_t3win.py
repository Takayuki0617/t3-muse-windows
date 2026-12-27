import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import t3win


class LoopbackTests(unittest.TestCase):
    def test_loopback_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            runtime = home / "userdata" / "server-runtime.json"
            runtime.parent.mkdir()
            with mock.patch.dict(os.environ, {"T3M_T3_HOME": str(home)}):
                for host, expected in (
                    ("127.0.0.1", "127.0.0.1"),
                    ("0.0.0.0", "127.0.0.1"),
                    ("localhost", "127.0.0.1"),
                    ("::1", "::1"),
                ):
                    runtime.write_text(json.dumps({"host": host, "port": 3773}))
                    self.assertEqual(t3win.server_address(), (expected, 3773))

    def test_non_loopback_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            runtime = home / "userdata" / "server-runtime.json"
            runtime.parent.mkdir()
            runtime.write_text(json.dumps({"host": "192.168.1.10", "port": 3773}))
            with mock.patch.dict(os.environ, {"T3M_T3_HOME": str(home)}):
                with self.assertRaises(t3win.T3WinError) as caught:
                    t3win.server_address()
            self.assertEqual(caught.exception.code, "T3_NOT_LOCAL")


class DescribeTests(unittest.TestCase):
    def test_question_choices(self):
        entry = t3win.describe_pending(
            {"id": "thread-1", "title": "Title"},
            {"id": "req-1", "kind": "user_input", "createdAt": "2026-12-27T00:00:00Z"},
            {
                "questions": [
                    {
                        "id": "q1",
                        "question": "Choose",
                        "options": [{"label": "A", "value": "a", "description": "first"}],
                    }
                ]
            },
        )
        self.assertTrue(entry["answerable"])
        self.assertEqual(entry["choices"][0]["answer"], "a")

    def test_approval_choices_respect_offered_decisions(self):
        entry = t3win.describe_pending(
            {"id": "thread-1", "title": "Title"},
            {"id": "req-1", "kind": "command"},
            {"prompt": "Run?", "options": [{"decision": "decline"}]},
        )
        self.assertEqual(entry["choices"], [{"answer": "deny"}])

    def test_missing_details_unanswerable(self):
        entry = t3win.describe_pending(
            {"id": "thread-1"}, {"id": "req-1", "kind": "permission"}, None
        )
        self.assertFalse(entry["answerable"])


class StatusTests(unittest.TestCase):
    def test_status_counts_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "statev2.sqlite"
            con = sqlite3.connect(db)
            con.executescript(
                """
                CREATE TABLE orchestration_v2_projection_threads (
                    thread_id TEXT, project_id TEXT, title TEXT,
                    default_provider TEXT, updated_at TEXT,
                    archived_at TEXT, deleted_at TEXT
                );
                CREATE TABLE orchestration_v2_projection_runs (
                    run_id TEXT, thread_id TEXT, ordinal INTEGER,
                    status TEXT, provider TEXT
                );
                CREATE TABLE orchestration_v2_projection_runtime_requests (
                    thread_id TEXT, kind TEXT, status TEXT
                );
                INSERT INTO orchestration_v2_projection_threads VALUES
                    ('t1','p1','One','codex','2026-12-27T01:00:00Z',NULL,NULL),
                    ('t2','p1','Two','claude','2026-12-27T00:00:00Z',NULL,NULL);
                INSERT INTO orchestration_v2_projection_runs VALUES
                    ('r1','t1',1,'running','codex');
                INSERT INTO orchestration_v2_projection_runtime_requests VALUES
                    ('t1','command','pending'),
                    ('t1','user_input','pending'),
                    ('t2','permission','resolved');
                """
            )
            con.commit()
            con.close()
            with mock.patch.dict(os.environ, {"T3M_DB": str(db)}):
                result = t3win.status()
            self.assertEqual(result["counts"]["pending_approvals"], 1)
            self.assertEqual(result["counts"]["pending_questions"], 1)
            self.assertEqual(result["threads"][0]["session_status"], "running")
            self.assertEqual(result["threads"][0]["run_id"], "r1")
            self.assertEqual(result["threads"][0]["run_ordinal"], 1)


class AnswerTests(unittest.TestCase):
    def test_user_approval_required_for_every_answer(self):
        with self.assertRaises(t3win.T3WinError) as caught:
            t3win.validate_answer_payload(
                {"request_id": "req-1", "response": "A", "user_approved": False}
            )
        self.assertEqual(caught.exception.code, "USER_APPROVAL_REQUIRED")

    def test_question_command_resolves_choice_value(self):
        command = t3win.respond_command(
            {"id": "thread-1"},
            {"id": "req-1", "kind": "user_input"},
            {
                "questions": [
                    {
                        "id": "q1",
                        "options": [{"label": "Alpha", "value": "a"}],
                        "allowCustomAnswer": False,
                    }
                ]
            },
            "Alpha",
        )
        self.assertEqual(command["answers"], {"q1": "a"})
        self.assertEqual(command["type"], "runtime-request.respond")

    def test_question_rejects_unoffered_choice(self):
        with self.assertRaises(t3win.T3WinError) as caught:
            t3win.respond_command(
                {"id": "thread-1"},
                {"id": "req-1", "kind": "user_input"},
                {
                    "questions": [
                        {
                            "id": "q1",
                            "options": [{"label": "A", "value": "a"}],
                            "allowCustomAnswer": False,
                        }
                    ]
                },
                "B",
            )
        self.assertEqual(caught.exception.code, "ANSWER_NOT_A_CHOICE")

    def test_approval_maps_to_single_use_accept(self):
        command = t3win.respond_command(
            {"id": "thread-1"},
            {"id": "req-1", "kind": "command"},
            {"options": [{"decision": "accept"}, {"decision": "decline"}]},
            "approve",
        )
        self.assertEqual(command["decision"], "accept")

    def test_multi_question_refused(self):
        with self.assertRaises(t3win.T3WinError) as caught:
            t3win.respond_command(
                {"id": "thread-1"},
                {"id": "req-1", "kind": "user_input"},
                {"questions": [{"id": "q1"}, {"id": "q2"}]},
                "A",
            )
        self.assertEqual(caught.exception.code, "MULTI_QUESTION")

    def test_audit_log_does_not_store_answer_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"T3WIN_HOME": tmp}):
                t3win.append_audit(
                    {
                        "request_id": "req-1",
                        "response_sha256": "abc",
                        "response_chars": 1,
                        "result": "answered",
                    }
                )
                text = t3win.audit_path().read_text(encoding="utf-8")
            self.assertIn('"request_id": "req-1"', text)
            self.assertNotIn('"response":', text)


class TokenFileTests(unittest.TestCase):
    def test_plain_token_file_refused(self):
        with self.assertRaises(t3win.T3WinError):
            t3win.unprotect_token(b"plain-token")

    @unittest.skipUnless(os.name == "nt", "DPAPI is Windows-only")
    def test_dpapi_round_trip(self):
        payload = t3win.protect_token("test-token-value")
        self.assertNotIn(b"test-token-value", payload)
        self.assertEqual(t3win.unprotect_token(payload), "test-token-value")

    @unittest.skipUnless(os.name == "nt", "DPAPI is Windows-only")
    def test_operate_token_uses_separate_entropy(self):
        payload = t3win.protect_token("operate-token-value", "operate")
        self.assertEqual(
            t3win.unprotect_token(payload, "operate"), "operate-token-value"
        )
        with self.assertRaises(Exception):
            t3win.unprotect_token(payload, "read")


if __name__ == "__main__":
    unittest.main()
