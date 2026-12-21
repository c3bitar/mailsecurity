<?php

declare(strict_types=1);

require_once __DIR__ . '/dnssec_verify.php';

final class MailSecuritySPF
{
    public static function explain(string $header, array $dkim): array
    {
        $unknown = [
            'state' => 'unknown',
            'detail' => 'Sem resultado confiável da entrega. SPF requer o IP SMTP e o domínio do envelope.',
        ];

        // Return-Path is only a hint for a policy lookup. Never use a Received
        // or a DKIM domain as proof of the connecting IP or MAIL FROM.
        if (($dkim['state'] ?? '') !== 'verified'
            || !is_string($dkim['signing_domain'] ?? null)
            || preg_match_all('/^Return-Path:(.*)$/mi', $header, $matches) !== 1
            || !preg_match('/^<([^<>]+)>$/D', trim($matches[1][0]), $path)
            || !filter_var($path[1], FILTER_VALIDATE_EMAIL)) {
            return $unknown;
        }

        $signer = strtolower($dkim['signing_domain']);
        $domain = strtolower(substr(strrchr($path[1], '@'), 1));
        if (!str_contains($signer, '.')
            || !filter_var($signer, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
            || ($domain !== $signer && !str_ends_with($domain, '.' . $signer))) {
            return $unknown;
        }

        $records = preg_grep('/^v=spf1(?: |$)/i', MailSecurityDNSSEC::authenticatedTxt($domain));
        if (count($records) === 1) {
            $unknown['detail'] = "Política SPF publicada hoje para $domain (DNSSEC). "
                . 'A autorização do IP na entrega não foi comprovada.';
        }
        return $unknown;
    }
}
