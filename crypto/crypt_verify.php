<?php

declare(strict_types=1);

final class MailSecurityCrypt
{
    public static function evaluate(
        array $data,
        string $raw
    ): array {
        $tls = $data['tls'] ?? 'unknown';
        $cipher = $data['cipher'] ?? 'unknown';
        $curve = $data['curve'] ?? 'unknown';
        $content = $data['content_crypto'] ?? 'unknown';

        $detail = 'Recebimento assinado: TLS ' . $tls
            . '; cifra: ' . $cipher
            . '; curva: ' . $curve;

        $state = 'unknown';

        if (
            in_array(
                $tls,
                ['1.0', '1.1', 'SSL', 'none'],
                true
            ) ||
            $content === 'failed'
        ) {
            return [
                'state' => 'failed',
                'detail' => $detail
                    . '; requisito criptografico nao atendido'
            ];
        }

        $normalizedCipher = strtoupper(
            str_replace('_', '-', $cipher)
        );

        $strong = preg_match(
            '~\\A(?:TLS1[.-][23]:)?'
            . '(?:TLS-)?'
            . '(?:(?:ECDHE|DHE)-(?:RSA|ECDSA)-)?'
            . '(?:WITH-)?'
            . '(?:AES-?(?:128|256)-?GCM'
            . '|CHACHA20-?POLY1305)'
            . '(?:[-:]SHA(?:256|384))?'
            . '(?::(?:128|256))?\\z~',
            $normalizedCipher
        ) === 1;

        if ($content === 'unknown') {
            // Somente mensagens simples podem receber
            // a classificacao "sem declaracao detectada".
            $normalized = str_replace(
                "\r\n", "\n", $raw
            );

            $parts = explode(
                "\n\n", $normalized, 2
            );

            if (count($parts) === 2) {
                $header = preg_replace(
                    '/\n[ \t]+/',
                    ' ',
                    $parts[0]
                );

                $plain = is_string($header)
                    && preg_match_all(
                        '/^Content-Type:[ \t]*(.+)$/mi',
                        $header,
                        $types
                    ) === 1
                    && preg_match(
                        '~\Atext/(?:plain|html)'
                        . '(?:[ \t]*;.*)?\z~i',
                        trim($types[1][0])
                    ) === 1;

                $encoding = preg_match_all(
                        '/^Content-Transfer-Encoding:'
                        . '[ \t]*(.+)$/mi',
                        $header,
                        $enc
                    );

                $body = $parts[1];

                if ($encoding === 1) {
                    $kind = strtolower(trim($enc[1][0]));

                    if ($kind === 'base64') {
                        $body = base64_decode($body, true);
                    } elseif ($kind === 'quoted-printable') {
                        $body = quoted_printable_decode($body);
                    } elseif (!in_array(
                        $kind,
                        ['7bit', '8bit', 'binary'],
                        true
                    )) {
                        $body = false;
                    }
                } elseif ($encoding !== 0) {
                    $body = false;
                }

                if (
                    $plain &&
                    is_string($body) &&
                    !preg_match(
                        '/-----BEGIN (?:PGP|CMS|PKCS7)/i',
                        $body
                    )
                ) {
                    $content = 'not_declared';
                }
            }
        }

        if (
            in_array($tls, ['1.2', '1.3'], true)
            && $strong
        ) {
            if (in_array(
                $curve,
                ['secp256r1', 'prime256v1'],
                true
            )) {
                $state = 'transition';
                $detail .= '; P-256 em transicao';

            } elseif (in_array(
                $content,
                ['verified', 'not_declared'],
                true
            )) {
                $state = 'verified';
            }
        }

        $detail .= '; conteudo: ' . match ($content) {
            'not_declared' =>
                'sem declaracao criptografica detectada',
            'verified' => 'criptografia validada',
            default => 'verificacao inconclusiva'
        };

        if ($curve === 'unknown') {
            $detail .= '; curva nao comprovada';
        }

        return [
            'state' => $state,
            'detail' => $detail
        ];
    }
}
