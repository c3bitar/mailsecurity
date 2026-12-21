"""Offline import of an operator-selected original Maildir delivery and trusted spamd log."""
import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import socket
import stat
import struct
import subprocess
from email import policy
from email.parser import BytesHeaderParser
from email.utils import parsedate_to_datetime
from pathlib import Path


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verified_signer(raw, sock):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(6)
        client.connect(str(sock))
        client.sendall(struct.pack("!I", len(raw)) + raw)
        with client.makefile("rb") as stream:
            result = json.loads(stream.readline(8192))
    require(result.get("state") == "verified", "DKIM verification unavailable")
    return result["signing_domain"].lower()


def extract(raw, mtime, lines, signer):
    require(0 < len(raw) <= 2105344, "Unsupported size")
    headers, sep, _ = raw.partition(b"\n\n")
    require(sep and len(headers) <= 131072, "Incomplete message")
    msg = BytesHeaderParser(policy=policy.default).parsebytes(headers + b"\n\n")
    require(not msg.defects and not any(
        name.lower().startswith(("x-local-mailsecurity", "x-local-ms-input-"))
        for name in msg.keys()
    ), "Invalid or already signed message")

    def single(name):
        values = msg.get_all(name, [])
        require(len(values) == 1 and not values[0].defects, "Invalid " + name)
        return str(values[0])

    mid = single("Message-ID")
    require(re.fullmatch(r"<[^<>\s,]+@[^<>\s,]+>", mid), "Invalid Message-ID")
    delivered = parsedate_to_datetime(single("Delivery-date"))
    require(delivered.tzinfo and abs(delivered.timestamp() - mtime) <= 2, "Maildir time mismatch")
    single("From")
    authors = msg["From"].addresses
    require(len(authors) == 1 and authors[0].domain.lower() == signer, "DKIM not aligned")
    signatures = [str(s) for s in msg.get_all("DKIM-Signature", [])
                  if re.search(r"(?:^|;)\s*d\s*=\s*" + re.escape(signer) + r"\s*(?:;|$)", str(s), re.I)]
    require(len(signatures) == 1, "Ambiguous signing identity")
    signed = re.search(r"(?:^|;)\s*h\s*=\s*([^;]+)", signatures[0], re.I)
    require(signed and {"message-id", "from"} <= {s.strip().lower() for s in signed[1].split(":")},
            "Author or Message-ID not signed")
    envelope = single("Return-Path")
    trace = str(msg["Received"])
    require(envelope.startswith("<") and "@" in envelope
            and "(envelope-from " + envelope + ")" in trace, "Envelope mismatch")
    require(parsedate_to_datetime(trace.rsplit(";", 1)[-1].strip()) == delivered,
            "Received time mismatch")
    report = single("X-Spam-Report")

    # The log, not the message, supplies the verdicts. Reject replays / ambiguous rows.
    hits = [line for line in lines if "spamd: result:" in line and ",mid=" + mid + "," in line]
    require(len(hits) == 1, "Expected one matching log record")
    match = re.fullmatch(
        r"(\S+) \S+ spamd\[\d+\]: spamd: result: [.] -?\d+ - ([A-Z0-9_,]+) "
        r"scantime=[0-9.]+,size=(\d+),user=[^,]+,uid=\d+,required_score=[0-9.]+,"
        r"rhost=localhost,raddr=127\.0\.0\.1,rport=\d+,mid=" + re.escape(mid) + r",autolearn=.*",
        hits[0].rstrip(),
    )
    require(match, "Unsupported spamd record")
    checked = datetime.datetime.fromisoformat(match[1])
    require(checked.tzinfo and -1 <= (delivered - checked).total_seconds() <= 5,
            "Log time mismatch")
    require(0 <= len(raw) - int(match[3]) <= len(headers) + 2, "Log size mismatch")
    symbols = set(match[2].split(","))
    require(symbols <= set(re.findall(r"\b[A-Z0-9_]+\b", report)), "Report mismatch")
    require("DKIM_VALID_AU" in symbols, "No author signature in log")

    def verdict(prefix):
        flags = {s for s in symbols if s.startswith(prefix + "_") and not s.startswith("SPF_HELO_")}
        return "pass" if flags == {prefix + "_PASS"} else "unknown"

    spf, dmarc = verdict("SPF"), verdict("DMARC")
    require((spf, dmarc) != ("unknown", "unknown"), "No unambiguous pass")
    return spf, dmarc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("message", "log", "key", "output", "dkim-socket"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--account", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    account = args.account.strip().lower().encode("ascii")
    require(re.fullmatch(rb"[^@\s]+@[^@\s]+", account), "Invalid account")
    for path in (args.message, args.key, args.log):
        require(stat.S_ISREG(path.lstat().st_mode), "Expected regular file")
    require(not args.key.stat().st_mode & 0o077, "Insecure key permissions")
    require(not args.log.stat().st_mode & 0o022, "Writable log")
    with args.message.open("rb") as source:
        raw = source.read(2105345).replace(b"\r\n", b"\n")
        require(not source.read(1), "Message too large")
        mtime = os.fstat(source.fileno()).st_mtime
    signer = verified_signer(raw, args.dkim_socket)
    with args.log.open(encoding="utf-8", errors="replace") as log:
        spf, dmarc = extract(raw, mtime, log, signer)
    digest = hashlib.sha384(account + b"\0" + raw).hexdigest()
    payload = f"mailsecurity-spamd-v1\n{digest}\n{spf}\n{dmarc}\n".encode("ascii")
    sig = subprocess.run(["openssl", "dgst", "-sha384", "-sign", str(args.key)],
                         input=payload, stdout=subprocess.PIPE, check=True, timeout=5).stdout
    record = dict(spf=spf, dmarc=dmarc, signature=base64.b64encode(sig).decode("ascii"))
    with (args.output / (digest + ".receipt")).open("x") as output:
        json.dump(record, output)
    print("Archived logged results:", "SPF", spf, "DMARC", dmarc)


if __name__ == "__main__":
    main()
