<?php

declare(strict_types=1);

final class MailSecurityDMARC
{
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
            '/^From:[ \t]*(.+)$/mi',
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
