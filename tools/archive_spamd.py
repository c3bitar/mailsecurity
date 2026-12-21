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
import tempfile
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


def existing_receipt(path, digest, key, history_public_key=None):
    """Return a verified prior result, failing closed on a bad receipt."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(info.st_mode) and not (info.st_mode & 0o022),
            "Existing receipt is not a safe regular file")
    require(info.st_size <= 1024, "Existing receipt is too large")
    try:
        record = json.loads(path.read_text(encoding="ascii"))
        require(isinstance(record, dict) and set(record) == {"spf", "dmarc", "signature"},
                "Invalid existing receipt")
        spf, dmarc = record["spf"], record["dmarc"]
        require(spf in {"pass", "fail", "unknown"}
                and dmarc in {"pass", "fail", "unknown"}
                and (spf, dmarc) != ("unknown", "unknown"),
                "Invalid existing receipt results")
        signature = base64.b64decode(record["signature"], validate=True)
        require(8 <= len(signature) <= 128, "Invalid existing receipt signature")
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, KeyError) as error:
        raise ValueError("Invalid existing receipt") from error

    payload = f"mailsecurity-spamd-v1\n{digest}\n{spf}\n{dmarc}\n".encode("ascii")
    try:
        with tempfile.TemporaryDirectory(prefix="mailsecurity-receipt-") as directory:
            os.chmod(directory, 0o700)
            public_key = Path(directory) / "public.pem"
            signature_file = Path(directory) / "signature.der"
            public = subprocess.run(
                ["openssl", "pkey", "-in", str(key), "-pubout"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=5,
            ).stdout
            public_key.write_bytes(public)
            os.chmod(public_key, 0o600)
            signature_file.write_bytes(signature)
            os.chmod(signature_file, 0o600)
            public_keys = [public_key]
            if history_public_key is not None:
                history_info = history_public_key.lstat()
                require(stat.S_ISREG(history_info.st_mode)
                        and not (history_info.st_mode & 0o022),
                        "History public key is not a safe regular file")
                public_keys.append(history_public_key)
            verified = any(subprocess.run(
                ["openssl", "dgst", "-sha384", "-verify", str(candidate),
                 "-signature", str(signature_file)],
                input=payload, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False, timeout=5,
            ).returncode == 0 for candidate in public_keys)
        require(verified,
                "Existing receipt is invalid or signed with another key")
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("Could not verify existing receipt") from error
    return spf, dmarc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("message", "log", "key", "output", "dkim-socket"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--history", type=Path,
                        help="persistent receipt directory used to skip prior imports")
    parser.add_argument("--history-public-key", type=Path,
                        help="additional public key accepted for existing receipts")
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
    digest = hashlib.sha384(account + b"\0" + raw).hexdigest()
    receipt_path = args.output / (digest + ".receipt")
    history_dir = args.history or args.output
    for directory in {args.output, history_dir}:
        require(stat.S_ISDIR(directory.lstat().st_mode), "Expected receipt directory")
        require(not (directory.stat().st_mode & 0o022), "Writable receipt directory")
    index_paths = [history_dir / (digest + ".receipt")]
    if receipt_path != index_paths[0]:
        index_paths.append(receipt_path)
    prior_results = [existing_receipt(path, digest, args.key, args.history_public_key)
                     for path in index_paths]
    found = [result for result in prior_results if result is not None]
    require(not found or all(result == found[0] for result in found),
            "Conflicting signed receipts for this message")
    if found:
        print("Already archived; skipped:", "SPF", found[0][0], "DMARC", found[0][1])
        return
    signer = verified_signer(raw, args.dkim_socket)
    with args.log.open(encoding="utf-8", errors="replace") as log:
        spf, dmarc = extract(raw, mtime, log, signer)
    payload = f"mailsecurity-spamd-v1\n{digest}\n{spf}\n{dmarc}\n".encode("ascii")
    sig = subprocess.run(["openssl", "dgst", "-sha384", "-sign", str(args.key)],
                         input=payload, stdout=subprocess.PIPE, check=True, timeout=5).stdout
    record = dict(spf=spf, dmarc=dmarc, signature=base64.b64encode(sig).decode("ascii"))
    try:
        with receipt_path.open("x") as output:
            json.dump(record, output)
    except FileExistsError:
        prior = existing_receipt(receipt_path, digest, args.key, args.history_public_key)
        require(prior is not None, "Receipt was created concurrently and is invalid")
        print("Already archived; skipped:", "SPF", prior[0], "DMARC", prior[1])
        return
    print("Archived logged results:", "SPF", spf, "DMARC", dmarc)


if __name__ == "__main__":
    main()
