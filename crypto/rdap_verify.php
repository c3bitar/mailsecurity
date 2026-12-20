<?php

declare(strict_types=1);

final class MailSecurityRDAP
{
    private static array $cache = [];

    public static function verify(
        string $domain
    ): ?array {
        $domain = strtolower($domain);

        if (array_key_exists(
            $domain,
            self::$cache
        )) {
            return self::$cache[$domain];
        }

        self::$cache[$domain] = null;

        if (
            strlen($domain) > 253 ||
            !filter_var(
                $domain,
                FILTER_VALIDATE_DOMAIN,
                FILTER_FLAG_HOSTNAME
            ) ||
            !str_contains($domain, '.')
        ) {
            return null;
        }

        try {
            $services = json_decode(
                file_get_contents(
                    __DIR__ . '/rdap-services.json'
                ),
                true,
                16,
                JSON_THROW_ON_ERROR
            );

            $labels = explode('.', $domain);
            $tld = end($labels);

            $base = $services[$tld] ?? null;

            if (
                !is_string($base) ||
                !str_starts_with($base, 'https://')
            ) {
                return null;
            }

            $url = $base . 'domain/' .
                rawurlencode($domain);

            $body = '';

            $ch = curl_init($url);

            if ($ch === false) {
                return null;
            }

            curl_setopt_array($ch, [
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_CONNECTTIMEOUT_MS => 1500,
                CURLOPT_TIMEOUT_MS => 3500,
                CURLOPT_HTTPHEADER => [
                    'Accept: application/rdap+json'
                ],
                CURLOPT_USERAGENT =>
                    'MailSecurity-RDAP/1.0',
                CURLOPT_WRITEFUNCTION =>
                    static function (
                        $handle,
                        string $chunk
                    ) use (&$body): int {
                        if (
                            strlen($body) +
                            strlen($chunk) > 524288
                        ) {
                            return 0;
                        }

                        $body .= $chunk;

                        return strlen($chunk);
                    }
            ]);

            $ok = curl_exec($ch);

            $status = curl_getinfo(
                $ch,
                CURLINFO_RESPONSE_CODE
            );

            unset($ch);

            if ($ok === false || $status !== 200) {
                return null;
            }

            $data = json_decode(
                $body,
                true,
                32,
                JSON_THROW_ON_ERROR
            );

            if (
                ($data['objectClassName'] ?? '') !==
                    'domain' ||
                strtolower(
                    $data['ldhName'] ?? ''
                ) !== $domain
            ) {
                return null;
            }

            return self::$cache[$domain] = [
                'state' => 'verified',
                'detail' =>
                    'Consulta atual: registro RDAP confirmado: '
                    . $domain
                    . '; nao comprova identidade do remetente'
            ];

        } catch (Throwable $error) {
            return null;
        }
    }
}
