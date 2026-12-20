<?php

declare(strict_types=1);

require_once __DIR__ . '/dnssec_verify.php';

require_once __DIR__ . '/dmarc_verify.php';

require_once __DIR__ . '/dkim_verify.php';

require_once __DIR__ . '/domain_verify.php';

final class MailSecurityRetroactive
{
    public static function apply(
        string $raw,
        array $result
    ): array {
        if (strlen($raw) > 2105344) {
            return $result;
        }

        $raw = str_replace("\r\n", "\n", $raw);
        $parts = explode("\n\n", $raw, 2);

        if (count($parts) !== 2) {
            return $result;
        }

        [$header, $body] = $parts;

        if (strlen($header) > 131072) {
            return $result;
        }

        $header = preg_replace(
            '/\n[ \t]+/',
            ' ',
            $header
        );

        if (!is_string($header)) {
            return $result;
        }

        // Nao confiar em Authentication-Results,
        // Received ou X-Spam-Report nao autenticados.

        if (
            ($result['DOMAIN']['state'] ?? '') === 'unknown'
            && preg_match_all(
                '/^From:[ \t]*(.+)$/mi',
                $header,
                $from
            ) === 1
        ) {
            $value = trim($from[1][0]);

            $address = null;

            if (filter_var($value, FILTER_VALIDATE_EMAIL)) {
                $address = $value;
            } elseif (
                preg_match(
                    '/\A[^<>@,]*<([^<>]+)>\z/',
                    $value,
                    $match
                )
                && filter_var(
                    $match[1],
                    FILTER_VALIDATE_EMAIL
                )
            ) {
                $address = $match[1];
            }

            if ($address !== null) {
                $domain = strtolower(
                    substr(
                        strrchr($address, '@'),
                        1
                    )
                );

                if (
                    strlen($domain) <= 253
                    && str_contains($domain, '.')
                    && filter_var(
                        $domain,
                        FILTER_VALIDATE_DOMAIN,
                        FILTER_FLAG_HOSTNAME
                    )
                    && !filter_var(
                        $domain,
                        FILTER_VALIDATE_IP
                    )
                ) {
                    $result['DOMAIN'] =
                        MailSecurityDomainVerifier::verify(
                            $domain
                        );
                }
            }
        }

        if (
            ($result['CRYPT']['state'] ?? '') === 'unknown'
        ) {
            $encrypted = preg_match(
                '~^Content-Type:[ \t]*'
                . '(?:multipart/encrypted'
                . '|application/(?:x-)?pkcs7-mime'
                . '|application/pgp-encrypted)\b~mi',
                $header
            ) === 1;

            $encrypted = $encrypted || str_contains(
                $body,
                '-----BEGIN PGP MESSAGE-----'
            );

            if ($encrypted) {
                $result['CRYPT']['detail'] =
                    'Retroativo: formato criptografico '
                    . 'declarado; criptografia nao validada; '
                    . 'TLS historico nao comprovado';
            } else {
                $result['CRYPT']['detail'] =
                    'Retroativo: criptografia nao comprovada; '
                    . 'TLS historico nao verificado';
            }
        }

        foreach (['SPF', 'DKIM', 'DMARC'] as $name) {
            if (
                ($result[$name]['state'] ?? '') === 'unknown'
            ) {
                $result[$name]['detail'] =
                    'Retroativo: autenticacao historica '
                    . 'ainda nao comprovada';
            }
        }

        if (
            ($result['DKIM']['state'] ?? '') === 'unknown'
        ) {
            $result['DKIM'] =
                MailSecurityDKIM::verify($raw);
        }

        if (
            ($result['DMARC']['state'] ?? '') === 'unknown'
        ) {
            $result['DMARC'] =
                MailSecurityDMARC::verify(
                    $header,
                    $result['DKIM']
                );
        }


        $result['DNSSEC'] = [
            'state' => 'transition',
            'detail' => 'DNSSEC: dominio nao comprovado'
        ];

        $dnsHeader = explode(
            "\n\n",
            str_replace("\r\n", "\n", $raw),
            2
        )[0];

        $dnsHeader = preg_replace(
            '/\n[ \t]+/',
            ' ',
            $dnsHeader
        );

        if (
            is_string($dnsHeader) &&
            preg_match_all(
                '/^From:[ \t]*(.+)$/mi',
                $dnsHeader,
                $dnsFrom
            ) === 1
        ) {
            $dnsAddress = trim($dnsFrom[1][0]);

            if (preg_match(
                '/\A[^<>@,]*<([^<>]+)>\z/',
                $dnsAddress,
                $dnsMatch
            )) {
                $dnsAddress = $dnsMatch[1];
            }

            if (filter_var(
                $dnsAddress,
                FILTER_VALIDATE_EMAIL
            )) {
                $dnsDomain = substr(
                    strrchr($dnsAddress, '@'),
                    1
                );

                $result['DNSSEC'] =
                    MailSecurityDNSSEC::verify(
                        $dnsDomain
                    );
            }
        }

        return $result;
    }
}
