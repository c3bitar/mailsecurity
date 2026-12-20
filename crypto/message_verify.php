<?php

declare(strict_types=1);

final class MailSecurityMessageVerifier
{
    public static function verify(
        string $raw,
        string $account
    ): ?array {
        try {
            if (strlen($raw) > 2105344) {
                return null;
            }

            $raw = str_replace(
                "\r\n", "\n", $raw
            );

            $parts = explode("\n\n", $raw, 2);

            if (count($parts) !== 2) {
                return null;
            }

            [$headers, $body] = $parts;

            $fields = preg_split(
                '/\n(?=[^ \t])/',
                $headers
            );

            if ($fields === false) {
                return null;
            }

            $payloads = [];
            $signatures = [];
            $clean = [];

            foreach ($fields as $field) {
                $pair = explode(':', $field, 2);

                if (count($pair) !== 2) {
                    return null;
                }

                [$name, $value] = $pair;

                $name = strtolower($name);

                if ($name === 'x-local-mailsecurity') {
                    $payloads[] = preg_replace(
                        '/[ \t\r\n]/',
                        '',
                        $value
                    );
                } elseif (
                    $name ===
                    'x-local-mailsecurity-signature'
                ) {
                    $signatures[] = preg_replace(
                        '/[ \t\r\n]/',
                        '',
                        $value
                    );
                } elseif (
                    str_starts_with(
                        $name,
                        'x-local-ms-input-'
                    )
                ) {
                    return null;
                } else {
                    $clean[] = $field;
                }
            }

            if (
                count($payloads) !== 1 ||
                count($signatures) !== 1
            ) {
                return null;
            }

            if (
                strlen($payloads[0]) > 16384 ||
                strlen($signatures[0]) > 256
            ) {
                return null;
            }

            $payload = base64_decode(
                $payloads[0], true
            );

            $signature = base64_decode(
                $signatures[0], true
            );

            if (
                $payload === false ||
                $signature === false ||
                strlen($signature) < 8 ||
                strlen($signature) > 128
            ) {
                return null;
            }

            $key = openssl_pkey_get_public(
                'file://' . __DIR__ .
                '/security-p384.pem'
            );

            if ($key === false) {
                return null;
            }

            $details = openssl_pkey_get_details(
                $key
            );

            if (
                $details === false ||
                $details['type'] !== OPENSSL_KEYTYPE_EC ||
                $details['bits'] !== 384 ||
                ($details['ec']['curve_name'] ?? '') !==
                    'secp384r1'
            ) {
                return null;
            }

            if (
                openssl_verify(
                    $payload,
                    $signature,
                    $key,
                    OPENSSL_ALGO_SHA384
                ) !== 1
            ) {
                return null;
            }

            $data = json_decode(
                $payload,
                true,
                16,
                JSON_THROW_ON_ERROR
            );

            if (!is_array($data)) {
                return null;
            }

            if (
                ($data['schema'] ?? null) !== 1 ||
                ($data['purpose'] ?? null) !==
                    'mailsecurity'
            ) {
                return null;
            }

            $account = strtolower(trim($account));

            if (
                $account === '' ||
                !is_string($data['account'] ?? null) ||
                !hash_equals(
                    $data['account'],
                    $account
                )
            ) {
                return null;
            }

            $unsigned =
                implode("\n", $clean) .
                "\n\n" . $body;

            $digest = hash('sha384', $unsigned);

            if (
                !is_string($data['digest'] ?? null) ||
                !preg_match(
                    '/\A[a-f0-9]{96}\z/',
                    $data['digest']
                )
            ) {
                return null;
            }

            if (!hash_equals(
                $data['digest'],
                $digest
            )) {
                // Dovecot LMTP prepends three delivery
                // headers after Exim signs the message.

                if (count($clean) < 4) {
                    return null;
                }

                if (
                    !preg_match(
                        '/\AReturn-Path:[ \t]*[^\n]*\z/i',
                        $clean[0]
                    ) ||
                    !preg_match(
                        '/\ADelivered-To:[ \t]*([^\n]+)\z/i',
                        $clean[1],
                        $delivered
                    ) ||
                    !preg_match(
                        '/\AReceived:/i',
                        $clean[2]
                    )
                ) {
                    return null;
                }

                if (!hash_equals(
                    $account,
                    strtolower(trim($delivered[1]))
                )) {
                    return null;
                }

                $trace = preg_replace(
                    '/\n[ \t]+/',
                    ' ',
                    $clean[2]
                );

                if (
                    !is_string($trace) ||
                    !preg_match(
                        '/\bwith[ \t]+LMTP\b/i',
                        $trace
                    )
                ) {
                    return null;
                }

                $candidate =
                    implode(
                        "\n",
                        array_slice($clean, 3)
                    ) .
                    "\n\n" . $body;

                if (!hash_equals(
                    $data['digest'],
                    hash('sha384', $candidate)
                )) {
                    return null;
                }
            }

            $auth = [
                'pass', 'fail', 'softfail',
                'neutral', 'none', 'temperror',
                'permerror', 'unknown'
            ];

            $allowed = [
                'spf' => $auth,
                'dkim' => $auth,
                'dmarc' => $auth,
                'tls' => [
                    '1.3', '1.2', '1.1',
                    '1.0', 'SSL', 'none',
                    'unknown'
                ],
                'curve' => [
                    'secp521r1', 'secp384r1',
                    'secp256r1', 'prime256v1',
                    'other', 'unknown'
                ],
                'domain' => [
                    'registered',
                    'not_registered',
                    'temporary_error',
                    'unknown'
                ],
                'content_crypto' => [
                    'not_declared', 'verified',
                    'failed', 'unknown'
                ]
            ];

            foreach ($allowed as $field => $values) {
                if (!in_array(
                    $data[$field] ?? null,
                    $values,
                    true
                )) {
                    return null;
                }
            }

            if (
                !is_string($data['cipher'] ?? null) ||
                !preg_match(
                    '~\A[A-Za-z0-9_.:+/-]{1,160}\z~',
                    $data['cipher']
                )
            ) {
                return null;
            }

            return $data;

        } catch (Throwable $error) {
            return null;
        }
    }
}
