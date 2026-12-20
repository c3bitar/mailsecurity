<?php

declare(strict_types=1);

require_once __DIR__ . '/rdap_verify.php';

final class MailSecurityDomainVerifier
{
    private static array $cache = [];

    public static function verify(string $domain): array
    {
        $domain = strtolower(trim($domain));

        if (isset(self::$cache[$domain])) {
            return self::$cache[$domain];
        }

        $result = [
            'state' => 'unknown',
            'detail' => 'Retroativo: dominio nao verificado'
        ];

        if (
            strlen($domain) > 253 ||
            !str_contains($domain, '.') ||
            !filter_var(
                $domain,
                FILTER_VALIDATE_DOMAIN,
                FILTER_FLAG_HOSTNAME
            ) ||
            filter_var($domain, FILTER_VALIDATE_IP) ||
            preg_match(
                '/\.(?:local|localhost|internal|invalid|test|onion|example)$/i',
                $domain
            )
        ) {
            return $result;
        }

        try {
            $records = @dns_get_record(
                $domain . '.',
                DNS_A | DNS_AAAA | DNS_MX | DNS_SOA
            );

            if ($records === false) {
                $result = [
                    'state' => 'transition',
                    'detail' =>
                        'Retroativo: consulta DNS indisponivel'
                ];
            } elseif (count($records) > 0) {
                $result = [
                    'state' => 'transition',
                    'detail' =>
                        'Retroativo: existencia DNS confirmada: '
                        . $domain
                        . '; registro RDAP ainda nao confirmado'
                ];
            } else {
                $result = [
                    'state' => 'unknown',
                    'detail' =>
                        'Retroativo: sem registros DNS consultados; '
                        . 'registro do dominio inconclusivo'
                ];
            }
        } catch (Throwable $error) {
            $result = [
                'state' => 'unknown',
                'detail' =>
                    'Retroativo: verificacao DNS inconclusiva'
            ];
        }

        $rdap = MailSecurityRDAP::verify($domain);

        if ($rdap !== null) {
            $result = $rdap;
        }

        self::$cache[$domain] = $result;

        return $result;
    }
}
