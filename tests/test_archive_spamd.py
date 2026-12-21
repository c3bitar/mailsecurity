import unittest
from datetime import datetime

from tools.archive_spamd import extract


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


if __name__ == '__main__':
    unittest.main()
