<?php

declare(strict_types=1);

require_once __DIR__ . '/dnssec_verify.php';

final class MailSecuritySPF
{
    private static function unknown(string $detail): array
    {
        return ['state' => 'unknown', 'detail' => $detail];
    }

    /** Extract only the envelope domain; this is not an SPF verdict. */
    public static function envelopeDomain(string $header): ?string
    {
        if (preg_match_all('/^Return-Path:[ \t]*(.*)$/mi', $header, $matches) !== 1
            || !preg_match('/\A<([^<>]+)>\z/D', trim($matches[1][0]), $path)
            || !filter_var($path[1], FILTER_VALIDATE_EMAIL)) {
            return null;
        }

        $at = strrpos($path[1], '@');
        if ($at === false) {
            return null;
        }

        $domain = strtolower(substr($path[1], $at + 1));
        if (!filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
            return null;
        }

        return $domain;
    }

    public static function explain(string $header): array
    {
        $domain = self::envelopeDomain($header);
        if ($domain === null) {
            return self::unknown(
                'SPF: dominio MAIL FROM ausente ou ambiguo; resultado da entrega nao comprovado'
            );
        }

        // SPF is independent of DKIM alignment. A current policy lookup can
        // explain the envelope domain but cannot prove the historical IP.
        $records = preg_grep(
            '/^v=spf1(?:[ \t]|$)/i',
            MailSecurityDNSSEC::authenticatedTxt($domain)
        ) ?: [];

        if (count($records) === 1) {
            return [
                'state' => 'transition',
                'detail' => "SPF: politica atual confirmada por DNSSEC em $domain; IP SMTP e resultado na entrega nao comprovados",
            ];
        }

        if (count($records) > 1) {
            return [
                'state' => 'failed',
                'detail' => "SPF: multiplos registros publicados em $domain (permerror); resultado historico da entrega nao comprovado",
            ];
        }

        return self::unknown(
            "SPF: nenhum registro unico autenticado por DNSSEC em $domain; resultado da entrega nao comprovado"
        );
    }
}
