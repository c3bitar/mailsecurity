<?php
// CLI-only, offline tests: no DNS requests are made.
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require __DIR__ . '/crypto/dnssec_verify.php';
$cases = [
    ['unbound', 53, 'udp://unbound:53'],
    ['resolver.example', 5353, 'udp://resolver.example:5353'],
    ['127.0.0.1', null, 'udp://127.0.0.1:53'],
    ['::1', '53', 'udp://[::1]:53'],
    ['', 53, null],
    ['https://unbound', 53, null],
    ['unbound:53', 53, null],
    ['unbound', 'invalid', null],
    ['unbound', 0, null],
    ['unbound', 65536, null],
];
foreach ($cases as [$host, $port, $expected]) {
    if (MailSecurityDNSSEC::endpoint($host, $port) !== $expected) {
        throw new RuntimeException('Resolver configuration test failed');
    }
}
putenv('MAILSECURITY_DNS_RESOLVER=unbound');
putenv('MAILSECURITY_DNS_PORT=53');
MailSecurityDNSSEC::configure('', 53);
$result = MailSecurityDNSSEC::verify('example.com');
if ($result['state'] === 'verified' || !str_contains($result['detail'], 'nao configurado')) {
    throw new RuntimeException('No-resolver fail-closed test failed');
}
echo "DNSSEC configuration tests passed\n";
