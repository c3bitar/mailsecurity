<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/crypto/crypt_verify.php';
require_once dirname(__DIR__) . '/crypto/indicator_policy.php';

function expectState(string $state, array $actual, string $case): void
{
    if (($actual['state'] ?? null) !== $state) {
        fwrite(STDERR, "$case: esperado $state, recebido " . ($actual['state'] ?? 'ausente') . "\n");
        exit(1);
    }
}

expectState(
    'verified',
    MailSecurityCrypt::evaluateRx([
        'tls' => '1.3',
        'cipher' => 'TLS_AES_256_GCM_SHA384',
        'curve' => 'secp384r1',
    ]),
    'RX TLS 1.3 forte'
);

expectState(
    'failed',
    MailSecurityCrypt::evaluateRx([
        'tls' => '1.1',
        'cipher' => 'AES128-SHA',
        'curve' => 'unknown',
    ]),
    'RX TLS obsoleto'
);

expectState(
    'unknown',
    MailSecurityCrypt::evaluateRx([]),
    'RX sem evidência assinada'
);
expectState(
    'unknown',
    MailSecurityIndicatorPolicy::unknown()['RX'],
    'RX presente na política da interface'
);

$pgp = "MIME-Version: 1.0\n"
    . "Content-Type: multipart/encrypted; protocol=application/pgp-encrypted; boundary=\"x\"\n\n"
    . "--x\nContent-Type: application/pgp-encrypted\n\nVersion: 1\n"
    . "--x\nContent-Type: application/octet-stream\n\n...\n--x--\n";
$pgpResult = MailSecurityCrypt::evaluateContent([], $pgp);
expectState('transition', $pgpResult, 'OpenPGP detectado sem chave');
if (!str_contains($pgpResult['detail'], 'sem chave do destinatario')) {
    fwrite(STDERR, "OpenPGP: detalhe sobre chave do destinatário ausente\n");
    exit(1);
}

$smime = "MIME-Version: 1.0\n"
    . "Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\n\n"
    . "AAECAwQ=\n";
expectState(
    'transition',
    MailSecurityCrypt::evaluateContent([], $smime),
    'S/MIME detectado sem chave'
);

$signedOnly = "Content-Type: multipart/signed; protocol=application/pgp-signature; boundary=x\n\n"
    . "--x\ntexto\n--x\nContent-Type: application/pgp-signature\n\n...\n--x--\n";
expectState(
    'unknown',
    MailSecurityCrypt::evaluateContent([], $signedOnly),
    'Assinatura não confundida com criptografia'
);

expectState(
    'verified',
    MailSecurityCrypt::evaluateContent(['content_crypto' => 'verified'], $pgp),
    'Evidência assinada de conteúdo validado'
);
expectState(
    'transition',
    MailSecurityCrypt::evaluateContent(['content_crypto' => 'not_declared'], ''),
    'Conteúdo sem criptografia declarado pelo servidor'
);

echo "RX/CRYPT tests passed\n";
