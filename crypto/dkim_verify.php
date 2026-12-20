<?php

declare(strict_types=1);

final class MailSecurityDKIM
{
    public static function verify(
        string $raw
    ): array {
        $unknown = [
            'state' => 'unknown',
            'detail' => 'Retroativo: DKIM inconclusivo'
        ];

        $size = strlen($raw);

        if ($size < 1 || $size > 2105344) {
            return $unknown;
        }

        $socket = @stream_socket_client(
            'unix://' . __DIR__ .
            '/retroactive-runtime/dkim.sock',
            $errno,
            $error,
            0.5
        );

        if ($socket === false) {
            return $unknown;
        }

        try {
            stream_set_timeout($socket, 4);

            $request = pack('N', $size) . $raw;
            $offset = 0;
            $deadline = microtime(true) + 4;

            while ($offset < strlen($request)) {
                if (microtime(true) > $deadline) {
                    return $unknown;
                }

                $written = @fwrite(
                    $socket,
                    substr($request, $offset, 65536)
                );

                if (!$written) {
                    return $unknown;
                }

                $offset += $written;
            }

            $response = fgets($socket, 8192);

            if ($response === false) {
                return $unknown;
            }

            $r = json_decode(
                $response,
                true,
                8,
                JSON_THROW_ON_ERROR
            );

            if (
                !is_array($r) ||
                !in_array(
                    $r['state'] ?? '',
                    ['verified', 'unknown'],
                    true
                ) ||
                !is_string($r['detail'] ?? null)
            ) {
                return $unknown;
            }

            return $r;

        } catch (Throwable $error) {
            return $unknown;

        } finally {
            fclose($socket);
        }
    }
}
