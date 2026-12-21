import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tools.archive_spamd_batch import (
    initialize_state, inspect_header, pending_candidates, read_log_index,
)
from test_archive_spamd import LOG, MTIME, RAW


class TestOfflineBatch(unittest.TestCase):
    def test_duplicate_log_mirrors_are_indexed_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "mail.log.1").write_text(LOG + "\n", encoding="utf-8")
            (root / "syslog.1").write_text(LOG + "\n", encoding="utf-8")
            index = read_log_index(root)
            self.assertEqual(index["<abc@sender.example>"], (LOG,))

    def test_header_maps_to_account_and_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            message_path = root / "sender.example" / "user" / "Maildir" / ".Sent" / "cur" / "one"
            message_path.parent.mkdir(parents=True)
            message_path.write_bytes(RAW)
            os.utime(message_path, (MTIME, MTIME))
            candidate = inspect_header(message_path, root, {
                "<abc@sender.example>": (LOG,),
            })
            self.assertEqual(candidate.account, "user@sender.example")
            self.assertEqual(candidate.message_id, "<abc@sender.example>")
            self.assertEqual(candidate.log_lines, (LOG,))

    def test_distinct_log_records_remain_ambiguous(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            message_path = root / "sender.example" / "user" / "Maildir" / "cur" / "one"
            message_path.parent.mkdir(parents=True)
            message_path.write_bytes(RAW)
            os.utime(message_path, (MTIME, MTIME))
            second = LOG.replace("scantime=1.3", "scantime=1.4")
            candidate = inspect_header(message_path, root, {
                "<abc@sender.example>": (LOG, second),
            })
            self.assertEqual(len(candidate.log_lines), 2)

    def test_transient_retry_waits_until_next_attempt_time(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            mailroot = root / "mail"
            message_path = mailroot / "sender.example" / "user" / "Maildir" / "cur" / "one"
            message_path.parent.mkdir(parents=True)
            message_path.write_bytes(RAW)
            os.utime(message_path, (MTIME, MTIME))
            logroot = root / "logs"
            logroot.mkdir()
            (logroot / "mail.log.1").write_text(LOG + "\n", encoding="utf-8")
            connection = sqlite3.connect(root / "state.sqlite3")
            initialize_state(connection)
            candidate = inspect_header(message_path, mailroot, read_log_index(logroot))
            now = datetime.now(timezone.utc)
            connection.execute(
                "INSERT INTO attempts(message_key,status,attempt_count,next_attempt,updated_at) "
                "VALUES(?,?,?,?,?)",
                (candidate.message_key, "retry", 1,
                 (now + timedelta(days=1)).isoformat(), now.isoformat()),
            )
            connection.commit()
            self.assertEqual(pending_candidates(mailroot, logroot, connection, now), [])
            connection.close()

    def test_existing_state_is_migrated_for_error_codes(self):
        with tempfile.TemporaryDirectory() as temporary:
            connection = sqlite3.connect(Path(temporary) / "state.sqlite3")
            connection.execute(
                "CREATE TABLE attempts (message_key TEXT PRIMARY KEY, status TEXT NOT NULL, "
                "attempt_count INTEGER NOT NULL, next_attempt TEXT, updated_at TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT INTO attempts VALUES(?,?,?,?,?)",
                ("a" * 96, "retry", 1, "2026-12-22T00:00:00+00:00", "2026-12-21T00:00:00+00:00"),
            )
            connection.execute(
                "INSERT INTO attempts VALUES(?,?,?,?,?)",
                ("b" * 96, "failed", 1, None, "2026-12-21T00:00:00+00:00"),
            )
            initialize_state(connection)
            row = connection.execute(
                "SELECT error_code,error_summary FROM attempts WHERE message_key=?", ("a" * 96,)
            ).fetchone()
            self.assertEqual(row[0], "previous_retry_unknown")
            self.assertIn("before error categories", row[1])
            self.assertEqual(connection.execute(
                "SELECT error_code FROM attempts WHERE message_key=?", ("b" * 96,)
            ).fetchone()[0], "previous_failure_unknown")
            connection.close()


if __name__ == "__main__":
    unittest.main()
