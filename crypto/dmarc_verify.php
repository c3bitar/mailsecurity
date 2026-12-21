<?php

declare(strict_types=1);

require_once __DIR__ . '/dnssec_verify.php';

final class MailSecurityDMARC
{
    /** Accept only an unambiguous, directly published policy. No suffix guessing. */
    public static function policy(array $records): ?string
    {
        $matches = preg_grep('/^v=DMARC1[ \t]*(?:;|$)/D', $records);
        if (count($matches) !== 1) {
            return null;
        }
        $tags = [];
        foreach (explode(';', rtrim(trim(reset($matches)), ';')) as $tag) {
            if (!preg_match('/^([a-z][a-z0-9_]*)[ \t]*=[ \t]*([ -~]+)$/iD', trim($tag), $pair)) {
                return null;
            }
            $name = strtolower($pair[1]);
            if (isset($tags[$name])) {
                return null;
            }
            $tags[$name] = strtolower(trim($pair[2]));
        }
        return in_array($tags['p'] ?? '', ['reject', 'quarantine', 'none'], true)
            ? $tags['p'] : null;
    }

    public static function verify(
        string $header,
        array $dkim
    ): array {
        $unknown = [
            'state' => 'unknown',
            'detail' =>
                'Retroativo: DMARC historico inconclusivo'
        ];

        if (
            ($dkim['state'] ?? '') !== 'verified' ||
            !is_string(
                $dkim['signing_domain'] ?? null
            )
        ) {
            return $unknown;
        }

        if (preg_match_all(
            '/^From:[ \t]*(.*)$/mi',
            $header,
            $from
        ) !== 1) {
            return $unknown;
        }

        $value = trim($from[1][0]);
        $address = null;

        if (filter_var(
            $value,
            FILTER_VALIDATE_EMAIL
        )) {
            $address = $value;
        } elseif (
            preg_match(
                '/\A[^<>@,]*<([^<>]+)>\z/',
                $value,
                $match
            ) &&
            filter_var(
                $match[1],
                FILTER_VALIDATE_EMAIL
            )
        ) {
            $address = $match[1];
        }

        if ($address === null) {
            return $unknown;
        }

        $domain = strtolower(
            substr(strrchr($address, '@'), 1)
        );

        $signer = strtolower(
            $dkim['signing_domain']
        );

        if (
            !filter_var(
                $domain,
                FILTER_VALIDATE_DOMAIN,
                FILTER_FLAG_HOSTNAME
            ) ||
            !filter_var(
                $signer,
                FILTER_VALIDATE_DOMAIN,
                FILTER_FLAG_HOSTNAME
            )
        ) {
            return $unknown;
        }

        if (!hash_equals($domain, $signer)) {
            return [
                'state' => 'unknown',
                'detail' =>
                    'Retroativo: alinhamento DKIM exato '
                    . 'nao confirmado; SPF e alinhamento '
                    . 'relaxado ainda nao verificados'
            ];
        }

        $policy = self::policy(MailSecurityDNSSEC::authenticatedTxt('_dmarc.' . $domain));
        if ($policy !== null) {
            return [
                'state' => 'verified',
                'detail' => "PASS na reavaliação atual por DKIM alinhado a $domain "
                    . "(DNSSEC, p=$policy). Sem registro do DMARC na entrega.",
            ];
        }

        return [
            'state' => 'transition',
            'detail' =>
                'Retroativo: DKIM valido e alinhado '
                . 'exatamente ao From: ' . $domain
                . '; politica DMARC historica '
                . 'nao comprovada'
        ];
    }
}
