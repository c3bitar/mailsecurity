<?php

final class MailSecurityVerifier
{
    public static function verify(
        string $payload,
        string $signature
    ): bool {
        return self::check($payload, $signature, __DIR__ . '/security-p384.pem');
    }

    public static function verifyHistory(string $payload, string $signature): bool
    {
        $signed = "mailsecurity-spamd-v1\n" . $payload;
        foreach ([
            __DIR__ . '/history-p384.pem',
            __DIR__ . '/history-automation.pub',
        ] as $keyPath) {
            if (self::check($signed, $signature, $keyPath)) {
                return true;
            }
        }

        return false;
    }

    private static function check(string $payload, string $signature, string $keyPath): bool
    {
        if (
            strlen($payload) === 0 ||
            strlen($payload) > 16384 ||
            strlen($signature) > 256
        ) {
            return false;
        }

        $raw = base64_decode($signature, true);

        if (
            $raw === false ||
            strlen($raw) < 8 ||
            strlen($raw) > 128
        ) {
            return false;
        }

        $pem = @file_get_contents($keyPath);

        if ($pem === false) {
            return false;
        }

        $key = openssl_pkey_get_public($pem);

        if ($key === false) {
            return false;
        }

        $details = openssl_pkey_get_details($key);

        if (
            $details === false ||
            $details['type'] !== OPENSSL_KEYTYPE_EC ||
            $details['bits'] !== 384 ||
            ($details['ec']['curve_name'] ?? '')
                !== 'secp384r1'
        ) {
            return false;
        }

        return openssl_verify(
            $payload,
            $raw,
            $key,
            OPENSSL_ALGO_SHA384
        ) === 1;
    }
}
