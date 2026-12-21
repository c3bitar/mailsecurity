<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require_once __DIR__ . '/../crypto/dnssec_verify.php';
require_once __DIR__ . '/../crypto/dmarc_verify.php';
require_once __DIR__ . '/../crypto/spf_verify.php';

function check(bool $ok, string $name): void
{
    if (!$ok) {
        throw new RuntimeException($name);
    }
    echo "OK $name\n";
}

$owner = '_dmarc.sender.example';
$q = "\x06_dmarc\x06sender\x07example\0" . pack('nn', 16, 1);
$txt = "\x09v=DMARC1;" . "\x09 p=reject";
$answer = "\xc0\x0c" . pack('nnNn', 16, 1, 60, strlen($txt)) . $txt;
$packet = static fn(int $flags) => pack('nnnnnn', 4, $flags, 1, 1, 0, 0) . $q . $answer;
$good = $packet(0x81a0);
$records = MailSecurityDNSSEC::parseTxt($good, 4, $owner);
check($records === ['v=DMARC1; p=reject'], 'TXT fragments assembled');
check(MailSecurityDMARC::policy($records) === 'reject', 'DMARC reject policy');
check(MailSecurityDMARC::policy(['v=DMARC1; p=none;']) === 'none', 'DMARC none policy');
check(MailSecurityDMARC::policy(array_merge($records, $records)) === null, 'duplicate policy');
check(MailSecurityDMARC::policy(['v=DMARC1; p=reject; p=none']) === null, 'duplicate tag');
check(MailSecurityDMARC::policy(['v=DMARC1; p=pass']) === null, 'invalid policy');
check(MailSecurityDNSSEC::parseTxt($good, 3, $owner) === [], 'wrong transaction');
check(MailSecurityDNSSEC::parseTxt($good, 4, 'other.example') === [], 'wrong DNS name');
check(MailSecurityDNSSEC::parseTxt(substr($good, 0, -1), 4, $owner) === [], 'incomplete TXT');
foreach ([0x8180, 0x83a0, 0x81b0, 0x81a2] as $flags) {
    check(MailSecurityDNSSEC::parseTxt($packet($flags), 4, $owner) === [], "unsafe DNS flags $flags");
}
MailSecurityDNSSEC::configure('');
$header = "Return-Path: <bounce@mail.sender.example>\nFrom: Sender <a@sender.example>";
$dkim = ['state' => 'verified', 'signing_domain' => 'sender.example'];
check(MailSecurityDMARC::verify($header, $dkim)['state'] === 'transition', 'alignment alone without DNS');
check(MailSecurityDMARC::verify($header . "\nFrom:", $dkim)['state'] === 'unknown', 'duplicate author');
check(MailSecurityDMARC::verify($header, ['state'=>'verified', 'signing_domain'=>'else.example'])['state'] === 'unknown', 'other signer');
$crossDomain = "Return-Path: <bounce@mailer.other.example>\nFrom: Sender <a@sender.example>";
check(MailSecuritySPF::envelopeDomain($crossDomain) === 'mailer.other.example', 'SPF envelope independent of DKIM domain');
check(MailSecuritySPF::envelopeDomain($crossDomain . "\nReturn-Path: <another@sender.example>") === null, 'ambiguous Return-Path rejected');
$forged = $header . "\nReceived: from example [192.0.2.3]\nAuthentication-Results: fake; spf=pass; dmarc=pass\nX-Spam-Report: SPF_PASS DMARC_PASS";
check(MailSecuritySPF::explain($forged)['state'] !== 'verified', 'untrusted headers cannot pass SPF');

// Load a copy of the receipt reader with a temporary key, never production keys.
$temp = sys_get_temp_dir() . '/mailsecurity-' . bin2hex(random_bytes(8));
mkdir($temp, 0700);
mkdir($temp . '/delivery-history', 0700);
try {
    foreach (['security_verify.php', 'delivery_history.php'] as $file) {
        copy(__DIR__ . '/../crypto/' . $file, $temp . '/' . $file);
    }
    require $temp . '/delivery_history.php';
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp384r1']);
    file_put_contents($temp . '/history-p384.pem', openssl_pkey_get_details($key)['key']);
    $raw = $header . "\n\nTest\n";
    $account = 'receiver@example.org';
    $id = hash('sha384', $account . "\0" . $raw);
    $file = $temp . '/delivery-history/' . $id . '.receipt';
    $payload = "mailsecurity-spamd-v1\n$id\npass\nunknown\n";
    openssl_sign($payload, $sig, $key, OPENSSL_ALGO_SHA384);
    $entry = ['spf'=>'pass', 'dmarc'=>'unknown', 'signature'=>base64_encode($sig)];
    file_put_contents($file, json_encode($entry));
    chmod($file, 0600);
    $result = MailSecurityDeliveryHistory::lookup(str_replace("\n", "\r\n", $raw), strtoupper($account));
    check(count($result) === 1 && $result['SPF']['state'] === 'verified', 'receipt and LF normalization');
    check(!MailSecurityDeliveryHistory::lookup($raw, 'other@example.org'), 'other account');
    check(!MailSecurityDeliveryHistory::lookup($raw . 'x', $account), 'modified content');
    $entry['dmarc'] = 'pass';
    file_put_contents($file, json_encode($entry));
    check(!MailSecurityDeliveryHistory::lookup($raw, $account), 'changed verdict');
} finally {
    foreach (glob($temp . '/delivery-history/*') as $file) {
        unlink($file);
    }
    rmdir($temp . '/delivery-history');
    foreach (glob($temp . '/*') as $file) {
        unlink($file);
    }
    rmdir($temp);
}
