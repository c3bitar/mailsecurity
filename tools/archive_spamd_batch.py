"""Rate-limited background queue for trusted local SpamAssassin delivery logs."""
import argparse
import contextlib
import datetime as dt
import fcntl
import gzip
import hashlib
import io
import os
import re
import sqlite3
import stat
import sys
import tempfile
import time
from dataclasses import dataclass
from email import policy
from email.parser import BytesHeaderParser
from email.utils import parsedate_to_datetime
from pathlib import Path

try:
    from .archive_spamd import main as archive_one
except ImportError:
    from archive_spamd import main as archive_one


LIMIT_RECORD = re.compile(r",mid=(<[^,\r\n]+>),autolearn=")
MAX_MESSAGE_SIZE = 2105344
MAX_HEADER_SIZE = 131072


@dataclass(frozen=True)
class Candidate:
    path: Path
    account: str
    message_id: str
    message_key: str
    mtime: float
    log_lines: tuple


def env_int(name, default, minimum=1, maximum=100000):
    try:
        value = int(os.environ.get(name, str(default)))
    except ValueError as error:
        raise ValueError(name + " must be an integer") from error
    if not minimum <= value <= maximum:
        raise ValueError(name + " is outside the supported range")
    return value


def read_log_index(log_root):
    rows = {}
    for pattern in ("mail.log*", "syslog*"):
        for path in sorted(log_root.glob(pattern)):
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                opener = gzip.open if path.suffix == ".gz" else open
                with opener(path, "rt", encoding="utf-8", errors="replace") as source:
                    for line in source:
                        if "spamd: result:" not in line:
                            continue
                        match = LIMIT_RECORD.search(line)
                        if match:
                            rows.setdefault(match[1], set()).add(line.rstrip("\r\n"))
            except (OSError, EOFError):
                continue
    return {message_id: tuple(sorted(lines)) for message_id, lines in rows.items()}


def mail_account(path, root):
    for maildir in path.parents:
        if maildir.name != "Maildir":
            continue
        parts = maildir.relative_to(root).parts
        if len(parts) < 3:
            return None
        domain, local = parts[0], parts[1]
        account = (local + "@" + domain).lower()
        try:
            account.encode("ascii")
        except UnicodeEncodeError:
            return None
        return account
    return None


def inspect_header(path, root, log_index):
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MESSAGE_SIZE:
            return None
        with path.open("rb") as source:
            raw = source.read(MAX_HEADER_SIZE + 2).replace(b"\r\n", b"\n")
        headers, separator, _ = raw.partition(b"\n\n")
        if not separator or len(headers) > MAX_HEADER_SIZE:
            return None
        message = BytesHeaderParser(policy=policy.default).parsebytes(headers + b"\n\n")
        if message.defects:
            return None
        ids = message.get_all("Message-ID", [])
        dates = message.get_all("Delivery-date", [])
        if len(ids) != 1 or len(dates) != 1:
            return None
        message_id = str(ids[0])
        log_lines = log_index.get(message_id, ())
        if not log_lines:
            return None
        delivery = parsedate_to_datetime(str(dates[0]))
        if not delivery.tzinfo or abs(delivery.timestamp() - info.st_mtime) > 2:
            return None
        account = mail_account(path, root)
        if account is None:
            return None
        key = hashlib.sha384(account.encode("ascii") + b"\0" + message_id.encode("ascii")).hexdigest()
        return Candidate(path, account, message_id, key, info.st_mtime, log_lines)
    except (OSError, UnicodeError, ValueError, TypeError):
        return None


def initialize_state(connection):
    connection.execute("CREATE TABLE IF NOT EXISTS attempts ("
                       "message_key TEXT PRIMARY KEY, status TEXT NOT NULL, "
                       "attempt_count INTEGER NOT NULL, next_attempt TEXT, updated_at TEXT NOT NULL, "
                       "error_code TEXT, error_summary TEXT)")
    columns = {row[1] for row in connection.execute("PRAGMA table_info(attempts)")}
    if "error_code" not in columns:
        connection.execute("ALTER TABLE attempts ADD COLUMN error_code TEXT")
    if "error_summary" not in columns:
        connection.execute("ALTER TABLE attempts ADD COLUMN error_summary TEXT")
    connection.execute(
        "UPDATE attempts SET error_code='previous_retry_unknown', "
        "error_summary='Retry recorded before error categories were stored.' "
        "WHERE status='retry' AND error_code IS NULL"
    )
    connection.execute(
        "UPDATE attempts SET error_code='previous_failure_unknown', "
        "error_summary='Failure recorded before error categories were stored.' "
        "WHERE status='failed' AND error_code IS NULL"
    )
    connection.execute("CREATE TABLE IF NOT EXISTS daily_usage ("
                       "day TEXT PRIMARY KEY, count INTEGER NOT NULL)")
    connection.commit()


def pending_candidates(mail_root, log_root, connection, now):
    log_index = read_log_index(log_root)
    candidates = {}
    for marker in ("cur", "new"):
        for folder in mail_root.rglob(marker):
            if not folder.is_dir() or folder.is_symlink():
                continue
            try:
                files = list(folder.iterdir())
            except OSError:
                continue
            for path in files:
                candidate = inspect_header(path, mail_root, log_index)
                if candidate is None:
                    continue
                row = connection.execute(
                    "SELECT status,attempt_count,next_attempt FROM attempts WHERE message_key=?",
                    (candidate.message_key,),
                ).fetchone()
                if row is not None:
                    status, count, next_attempt = row
                    if status in {"done", "failed"} or count >= 3:
                        continue
                    if status == "retry" and next_attempt and next_attempt > now.isoformat():
                        continue
                if len(candidate.log_lines) != 1:
                    record_attempt(
                        connection, candidate, "failed", 1, None, now,
                        "ambiguous_log", "Multiple distinct SpamAssassin records matched.",
                    )
                    continue
                previous = candidates.get(candidate.message_key)
                if previous is None or candidate.mtime < previous.mtime:
                    candidates[candidate.message_key] = candidate
    return sorted(candidates.values(), key=lambda item: (item.mtime, item.message_key))


def record_attempt(connection, candidate, status, attempt_count, next_attempt, now,
                   error_code=None, error_summary=None):
    connection.execute(
        "INSERT INTO attempts(message_key,status,attempt_count,next_attempt,updated_at,error_code,error_summary) "
        "VALUES(?,?,?,?,?,?,?) ON CONFLICT(message_key) DO UPDATE SET "
        "status=excluded.status,attempt_count=excluded.attempt_count,"
        "next_attempt=excluded.next_attempt,updated_at=excluded.updated_at,"
        "error_code=excluded.error_code,error_summary=excluded.error_summary",
        (candidate.message_key, status, attempt_count,
         next_attempt.isoformat() if next_attempt else None, now.isoformat(),
         error_code, error_summary),
    )


def invoke_archiver(candidate, args):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="spamd-row-",
                                     dir=args.state.parent, delete=False) as log_file:
        os.chmod(log_file.name, 0o600)
        log_file.write(candidate.log_lines[0] + "\n")
        log_path = Path(log_file.name)
    output, errors = io.StringIO(), io.StringIO()
    saved_argv = sys.argv
    sys.argv = [
        "archive_spamd.py", "--message", str(candidate.path),
        "--account", candidate.account, "--log", str(log_path),
        "--key", str(args.key), "--output", str(args.history),
        "--history", str(args.history), "--history-public-key", str(args.history_public_key),
        "--dkim-socket", str(args.dkim_socket),
    ]
    try:
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            archive_one()
        return True, output.getvalue(), errors.getvalue()
    except Exception as error:
        return False, "", str(error) + " " + errors.getvalue()
    finally:
        sys.argv = saved_argv
        log_path.unlink(missing_ok=True)


def run_once(args):
    args.state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(args.state.parent, 0o700)
    lock_path = args.state.with_suffix(args.state.suffix + ".lock")
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("offline-check: already running", flush=True)
            return False
        connection = sqlite3.connect(args.state, timeout=10)
        os.chmod(args.state, 0o600)
        initialize_state(connection)
        now = dt.datetime.now().astimezone()
        day = now.date().isoformat()
        used_row = connection.execute("SELECT count FROM daily_usage WHERE day=?", (day,)).fetchone()
        used = used_row[0] if used_row else 0
        if used >= args.limit:
            print("offline-check: daily limit reached", flush=True)
            connection.close()
            return False
        candidates = pending_candidates(args.mail_root, args.log_root, connection, now)
        connection.commit()
        if not candidates:
            print("offline-check: no pending candidate", flush=True)
            connection.close()
            return False
        candidate = candidates[0]
        connection.execute(
            "INSERT INTO daily_usage(day,count) VALUES(?,1) "
            "ON CONFLICT(day) DO UPDATE SET count=count+1", (day,),
        )
        old = connection.execute(
            "SELECT attempt_count FROM attempts WHERE message_key=?", (candidate.message_key,)
        ).fetchone()
        attempt_count = (old[0] if old else 0) + 1
        connection.commit()

        ok, message, error = invoke_archiver(candidate, args)
        finished = dt.datetime.now().astimezone()
        if ok:
            raw = candidate.path.read_bytes().replace(b"\r\n", b"\n")
            digest = hashlib.sha384(candidate.account.encode("ascii") + b"\0" + raw).hexdigest()
            receipt = args.history / (digest + ".receipt")
            if receipt.is_file() and not receipt.is_symlink():
                os.chown(receipt, 0, args.web_gid)
                os.chmod(receipt, 0o640)
            record_attempt(connection, candidate, "done", attempt_count, None, finished)
            print("offline-check: archived or already archived", flush=True)
        else:
            lower_error = error.lower()
            if "dkim verification unavailable" in lower_error:
                error_code = "dkim_unavailable"
                error_summary = "Local DKIM checker did not return a verified result."
            elif "timed out" in lower_error:
                error_code = "dkim_timeout"
                error_summary = "Local DKIM verification timed out."
            elif "existing receipt" in lower_error:
                error_code = "receipt_invalid"
                error_summary = "An existing receipt failed signature or safety checks."
            elif "log record" in lower_error or "log mismatch" in lower_error:
                error_code = "log_mismatch"
                error_summary = "Message and trusted SpamAssassin log did not match."
            else:
                error_code = "verification_rejected"
                error_summary = "Validation rejected the message or its evidence."
            transient = error_code in {"dkim_unavailable", "dkim_timeout"}
            next_attempt = finished + dt.timedelta(days=1) if transient and attempt_count < 3 else None
            status = "retry" if next_attempt else "failed"
            record_attempt(connection, candidate, status, attempt_count, next_attempt, finished,
                           error_code, error_summary)
            print("offline-check: verification failed category=" + error_code, flush=True)
        connection.commit()
        connection.close()
        return True
    finally:
        os.close(lock_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mail-root", type=Path, default=Path(os.environ.get(
        "OFFLINE_MAIL_ROOT", "/var/lib/docker/volumes/mail-production-maildata/_data")))
    parser.add_argument("--log-root", type=Path, default=Path(os.environ.get("OFFLINE_LOG_ROOT", "/var/log")))
    parser.add_argument("--history", type=Path, default=Path(os.environ.get(
        "OFFLINE_HISTORY", "/opt/mail-docker/production-webmail/plugins/mailsecurity/crypto/delivery-history")))
    parser.add_argument("--state", type=Path, default=Path(os.environ.get(
        "OFFLINE_STATE", "/opt/mail-docker/production-mailsecurity/offline-checker/state.sqlite3")))
    parser.add_argument("--key", type=Path, default=Path(os.environ.get(
        "OFFLINE_SIGNING_KEY", "/opt/mail-docker/production-mailsecurity/offline-checker/history-p384.key")))
    parser.add_argument("--history-public-key", type=Path, default=Path(os.environ.get(
        "OFFLINE_LEGACY_PUBLIC_KEY", "/opt/mail-docker/production-webmail/plugins/mailsecurity/crypto/history-p384.pem")))
    parser.add_argument("--dkim-socket", type=Path, default=Path(os.environ.get(
        "OFFLINE_DKIM_SOCKET", "/opt/mail-docker/production-webmail/plugins/mailsecurity/crypto/retroactive-runtime/dkim.sock")))
    parser.add_argument("--limit", type=int, default=env_int("OFFLINE_MAX_PER_DAY", 500,
                                                              maximum=500))
    parser.add_argument("--interval", type=int, default=env_int("OFFLINE_INTERVAL_SECONDS", 173,
                                                                   minimum=10, maximum=86400))
    parser.add_argument("--idle-interval", type=int, default=env_int(
        "OFFLINE_IDLE_INTERVAL_SECONDS", 3600, minimum=60, maximum=86400))
    parser.add_argument("--web-gid", type=int, default=env_int("OFFLINE_WEB_GID", 33,
                                                                minimum=1, maximum=65535))
    parser.add_argument("--loop", action="store_true")
    args = parser.parse_args()
    if args.limit > 500 or args.limit < 1:
        raise ValueError("OFFLINE_MAX_PER_DAY must be between 1 and 500")
    if not 10 <= args.interval <= 86400 or not 60 <= args.idle_interval <= 86400:
        raise ValueError("Offline checker intervals are outside the supported range")
    while True:
        worked = run_once(args)
        if not args.loop:
            return
        time.sleep(args.interval if worked else args.idle_interval)


if __name__ == "__main__":
    main()
