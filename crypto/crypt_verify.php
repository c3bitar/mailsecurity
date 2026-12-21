<?php

declare(strict_types=1);

/**
 * Split receive-transport security (RX) from message-content encryption
 * (CRYPT). Only signed MTA evidence can produce a verified result.
 */
final class MailSecurityCrypt
{
    public static function evaluateRx(array $data): array
    {
        $tls = $data['tls'] ?? 'unknown';
        $cipher = $data['cipher'] ?? 'unknown';
        $curve = $data['curve'] ?? 'unknown';

        $detail = 'Recepcao (RX): TLS ' . $tls
            . '; cifra: ' . $cipher
            . '; curva: ' . $curve;

        if (!in_array($tls, ['1.2', '1.3'], true)) {
            if ($tls === 'unknown') {
                return self::result(
                    'unknown',
                    'RX: TLS da entrega nao comprovado por evidência assinada'
                );
            }

            return self::result(
                'failed',
                $detail . '; TLS ausente ou obsoleto'
            );
        }

        if ($cipher === 'unknown' || $cipher === '') {
            return self::result(
                'transition',
                $detail . '; suite de cifra nao informada'
            );
        }

        $normalizedCipher = strtoupper(
            str_replace('_', '-', $cipher)
        );
        $strong = preg_match(
            '~\A(?:TLS1[.-][23]:)?'
            . '(?:TLS-)?'
            . '(?:(?:ECDHE|DHE)-(?:RSA|ECDSA)-)?'
            . '(?:WITH-)?'
            . '(?:AES-?(?:128|256)-?GCM'
            . '|CHACHA20-?POLY1305)'
            . '(?:[-:]SHA(?:256|384))?'
            . '(?::(?:128|256))?\z~',
            $normalizedCipher
        ) === 1;

        if (!$strong) {
            return self::result(
                'failed',
                $detail . '; suite fora da lista de cifras aprovadas'
            );
        }

        if ($curve === 'secp256r1' || $curve === 'prime256v1') {
            return self::result(
                'transition',
                $detail . '; transporte cifrado, curva P-256 em transicao'
            );
        }

        if ($curve === 'unknown') {
            $detail .= '; transporte cifrado, curva nao informada';
        }

        return self::result('verified', $detail . '; transporte cifrado');
    }

    public static function evaluateContent(array $data, string $raw): array
    {
        $content = $data['content_crypto'] ?? 'unknown';

        if ($content === 'verified') {
            return self::result(
                'verified',
                'CRYPT: criptografia do conteudo validada pela evidencia assinada da entrega'
            );
        }

        if ($content === 'failed') {
            return self::result(
                'failed',
                'CRYPT: validacao da criptografia do conteudo falhou na entrega'
            );
        }

        if ($content === 'not_declared') {
            return self::result(
                'transition',
                'CRYPT: evidencia assinada indica que nao foi declarada criptografia do conteudo'
            );
        }

        $format = self::detectEnvelopeFormat($raw);
        if ($format === 'pgp-encrypted') {
            return self::result(
                'transition',
                'CRYPT: formato OpenPGP criptografado detectado; sem chave do destinatario nao e possivel validar ou descriptografar'
            );
        }

        if ($format === 'smime-enveloped') {
            return self::result(
                'transition',
                'CRYPT: envelope S/MIME detectado; sem chave do destinatario nao e possivel validar ou descriptografar'
            );
        }

        if ($format === 'smime-opaque') {
            return self::result(
                'unknown',
                'CRYPT: container S/MIME detectado; tipo e criptografia nao confirmados'
            );
        }

        if ($format === 'signed-only') {
            return self::result(
                'unknown',
                'CRYPT: assinatura S/MIME/OpenPGP detectada; assinatura nao significa conteudo criptografado'
            );
        }

        return self::result(
            'unknown',
            'CRYPT: criptografia do conteudo nao comprovada'
        );
    }

    private static function detectEnvelopeFormat(string $raw): string
    {
        if ($raw === '' || strlen($raw) > 2105344) {
            return 'unknown';
        }

        $normalized = str_replace("\r\n", "\n", $raw);
        $parts = explode("\n\n", $normalized, 2);
        if (count($parts) !== 2 || strlen($parts[0]) > 131072) {
            return 'unknown';
        }

        // MIME declarations can occur in nested parts. These matches only
        // report an unverified format; they never produce a green result.
        $message = preg_replace('/\n[ \t]+/', ' ', $normalized);
        if (!is_string($message)) {
            return 'unknown';
        }
        if (preg_match(
            '/^Content-Type:[ \t]*multipart\/encrypted\b[^\n]*'
            . 'protocol[ \t]*=[ \t]*"?application\/pgp-encrypted/mi',
            $message
        ) || preg_match(
            '/^Content-Type:[ \t]*application\/pgp-encrypted\b/mi',
            $message
        ) || str_contains($parts[1], '-----BEGIN PGP MESSAGE-----')) {
            return 'pgp-encrypted';
        }

        if (preg_match(
            '/^Content-Type:[ \t]*application\/(?:x-)?pkcs7-mime\b'
            . '[^\n]*smime-type[ \t]*=[ \t]*"?enveloped-data\b/mi',
            $message
        )) {
            return 'smime-enveloped';
        }

        if (preg_match(
            '/^Content-Type:[ \t]*application\/(?:x-)?pkcs7-mime\b/mi',
            $message
        )) {
            return 'smime-opaque';
        }

        if (
            preg_match(
                '/^Content-Type:[ \t]*multipart\/signed\b/mi',
                $message
            ) || preg_match(
                '/^Content-Type:[ \t]*application\/(?:x-)?pkcs7-signature\b/mi',
                $message
            ) || preg_match(
                '/^Content-Type:[ \t]*application\/pgp-signature\b/mi',
                $message
            ) || str_contains($parts[1], '-----BEGIN PGP SIGNED MESSAGE-----')
        ) {
            return 'signed-only';
        }

        return 'unknown';
    }

    private static function result(string $state, string $detail): array
    {
        return ['state' => $state, 'detail' => $detail];
    }
}
