import base64
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from tools.archive_spamd import existing_receipt, extract, main


DATE = "Mon, 01 Jun 2026 14:20:30 +0000"
MTIME = datetime.fromisoformat("2026-06-01T14:20:30+00:00").timestamp()
RAW = f"""Return-Path: <bounce@mail.sender.example>
Delivery-date: {DATE}
Received: from mx.example (envelope-from <bounce@mail.sender.example>); {DATE}
From: Sender <info@sender.example>
Message-ID: <abc@sender.example>
DKIM-Signature: d=sender.example; h=From:Message-ID; b=test
X-Spam-Report: DKIM_VALID_AU SPF_PASS SPF_HELO_PASS DMARC_PASS SPF_FAIL

test
""".encode()
LOG = ("2026-06-01T14:20:29+00:00 host spamd[987]: spamd: result: . -1 - "
       "DKIM_VALID_AU,SPF_PASS,SPF_HELO_PASS,DMARC_PASS scantime=1.3,size=200,"
       "user=filter,uid=100,required_score=5.0,rhost=localhost,raddr=127.0.0.1,"
       "rport=34567,mid=<abc@sender.example>,autolearn=no")


class TestArchive(unittest.TestCase):
    def test_unique_log(self):
        self.assertEqual(extract(RAW, MTIME, [LOG], 'sender.example'), ('pass', 'pass'))

    def test_independent_verdicts(self):
        for flag in ('', 'SPF_PASS,SPF_FAIL,'):
            log = LOG.replace('SPF_PASS,', flag)
            self.assertEqual(extract(RAW, MTIME, [log], 'sender.example'), ('unknown', 'pass'))

    def test_untrusted_or_ambiguous(self):
        for rows in ([], [LOG, LOG], [LOG.replace('14:20', '14:21')],
                     [LOG.replace('<abc@', '<xyz@')], [LOG.replace('size=200', 'size=9999')]):
            with self.assertRaises(ValueError):
                extract(RAW, MTIME, rows, 'sender.example')

    def test_mismatch(self):
        for raw, mtime, signer in (
            (RAW, MTIME + 10, 'sender.example'),
            (RAW, MTIME, 'other.example'),
            (RAW.replace(b'h=From:Message-ID', b'h=From'), MTIME, 'sender.example'),
            (b'X-Local-MailSecurity: bad\n' + RAW, MTIME, 'sender.example'),
            (RAW.replace(b'SPF_PASS', b'X'), MTIME, 'sender.example'),
        ):
            with self.assertRaises(ValueError):
                extract(raw, mtime, [LOG], signer)

    def test_signed_receipt_skips_before_rechecking_message(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            key = root / "audit.pem"
            message = root / "message.eml"
            log = root / "spamd.log"
            output = root / "receipts"
            history = root / "installed-history"
            legacy_key = root / "legacy.pem"
            legacy_public = root / "legacy-public.pem"
            output.mkdir(mode=0o700)
            history.mkdir(mode=0o700)
            message.write_bytes(RAW)
            log.write_text("", encoding="utf-8")
            os.chmod(log, 0o600)
            subprocess.run(
                ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout",
                 "-out", str(key)], check=True, stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout",
                 "-out", str(legacy_key)], check=True, stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "pkey", "-in", str(legacy_key), "-pubout", "-out",
                 str(legacy_public)], check=True, stdout=subprocess.DEVNULL,
            )
            os.chmod(key, 0o600)
            os.chmod(legacy_key, 0o600)
            os.chmod(legacy_public, 0o644)
            account = "user@example.test"
            digest = hashlib.sha384(account.encode() + b"\0" + RAW).hexdigest()
            payload = f"mailsecurity-spamd-v1\n{digest}\npass\npass\n".encode()
            signature = subprocess.run(
                ["openssl", "dgst", "-sha384", "-sign", str(legacy_key)], input=payload,
                check=True, stdout=subprocess.PIPE,
            ).stdout
            receipt = history / (digest + ".receipt")
            receipt.write_text(json.dumps({
                "spf": "pass", "dmarc": "pass",
                "signature": base64.b64encode(signature).decode("ascii"),
            }), encoding="ascii")
            os.chmod(receipt, 0o600)

            self.assertEqual(existing_receipt(receipt, digest, key, legacy_public),
                             ("pass", "pass"))
            arguments = ["archive_spamd.py", "--message", str(message), "--account", account,
                         "--log", str(log), "--key", str(key), "--output", str(output),
                         "--history", str(history),
                         "--history-public-key", str(legacy_public),
                         "--dkim-socket", str(root / "missing.sock")]
            captured = io.StringIO()
            with patch.object(sys, "argv", arguments), \
                    patch("tools.archive_spamd.verified_signer") as verify, \
                    contextlib.redirect_stdout(captured):
                main()
            verify.assert_not_called()
            self.assertIn("Already archived; skipped", captured.getvalue())

            receipt.write_text('{"spf":"pass","dmarc":"pass","signature":"bad"}',
                               encoding="ascii")
            with self.assertRaises(ValueError):
                existing_receipt(receipt, digest, key)


if __name__ == '__main__':
    unittest.main()
