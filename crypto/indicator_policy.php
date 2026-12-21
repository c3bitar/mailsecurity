<?php

declare(strict_types=1);

require_once __DIR__ . '/crypt_verify.php';

require_once __DIR__ . '/message_verify.php';
require_once __DIR__ . '/delivery_history.php';
require_once __DIR__ . '/retroactive.php';

final class MailSecurityIndicatorPolicy
{
    public static function unknown(): array
    {
        $result = [];

        foreach (
            ['SPF', 'DKIM', 'DMARC', 'DOMAIN', 'DNSSEC', 'RX', 'CRYPT']
            as $name
        ) {
            $result[$name] = [
                'state' => $name === 'DNSSEC' ? 'transition' : 'unknown',
                'detail' => 'Evidencia nao verificada'
            ];
        }

        return $result;
    }

    private static function item(
        string $state,
        string $detail
    ): array {
        return [
            'state' => $state,
            'detail' => $detail
        ];
    }

    public static function evaluate(
        string $raw,
        string $account
    ): array {
        $result = self::unknown();

        $data = MailSecurityMessageVerifier::verify(
            $raw,
            $account
        );

        if ($data === null) {
            $headers = preg_split(
                '/\r?\n\r?\n/',
                $raw,
                2
            )[0];

            if (preg_match(
                '/^X-Local-(?:MailSecurity(?:-Signature)?|MS-Input-[^:]+):/mi',
                $headers
            )) {
                foreach ($result as &$item) {
                    $item['detail'] =
                        'Evidencia local presente, mas invalida';
                }
                unset($item);

                return $result;
            }

            // Only legacy mail without local evidence can use an archived result.
            $result = MailSecurityDeliveryHistory::lookup($raw, $account) + $result;
            return MailSecurityRetroactive::apply(
                $raw,
                $result
            );
        }

        foreach (['spf', 'dkim', 'dmarc'] as $name) {
            $status = $data[$name];

            $state = match ($status) {
                'pass' => 'verified',
                'fail', 'permerror' => 'failed',
                'softfail', 'neutral', 'temperror'
                    => 'transition',
                default => 'unknown'
            };

            $result[strtoupper($name)] =
                self::item($state, strtoupper($status));
        }

        $result['DOMAIN'] = match ($data['domain']) {
            'registered' => self::item(
                'verified',
                'Registro do dominio confirmado'
            ),
            'not_registered' => self::item(
                'failed',
                'Dominio nao registrado'
            ),
            'temporary_error' => self::item(
                'transition',
                'Consulta temporariamente indisponivel'
            ),
            default => self::item(
                'unknown',
                'Registro do dominio nao verificado'
            )
        };

        $result['RX'] = MailSecurityCrypt::evaluateRx($data);
        $result['CRYPT'] = MailSecurityCrypt::evaluateContent($data, $raw);

        return MailSecurityRetroactive::apply($raw, $result, $data);
    }
}
