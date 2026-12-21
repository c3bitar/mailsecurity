<?php

declare(strict_types=1);

require_once __DIR__ . '/security_verify.php';

/** Detached audit of a trusted spamd log, never data supplied in mail headers. */
final class MailSecurityDeliveryHistory
{
    public static function lookup(string $raw, string $account): array
    {
        $account = strtolower(trim($account));
        if ($account === '' || strlen($raw) > 2105344) {
            return [];
        }

        $id = hash('sha384', $account . "\0" . str_replace("\r\n", "\n", $raw));
        $directory = __DIR__ . '/delivery-history';
        $path = $directory . '/' . $id . '.receipt';
        if (!is_dir($directory) || is_link($directory) || is_link($path) || !is_file($path)) {
            return [];
        }
        $directoryMode = @fileperms($directory);
        $fileMode = @fileperms($path);
        if ($directoryMode === false || $fileMode === false
            || ($directoryMode & 0022) !== 0 || ($fileMode & 0022) !== 0) {
            return [];
        }

        try {
            $json = @file_get_contents($path, false, null, 0, 1025);
            if (!is_string($json) || strlen($json) > 1024) {
                return [];
            }
            $record = json_decode($json, true, 4, JSON_THROW_ON_ERROR);
            $spf = $record['spf'] ?? null;
            $dmarc = $record['dmarc'] ?? null;
            $allowed = ['pass', 'fail', 'unknown'];
            if (!in_array($spf, $allowed, true) || !in_array($dmarc, $allowed, true)
                || !is_string($record['signature'] ?? null)
                || !MailSecurityVerifier::verifyHistory(
                    "$id\n$spf\n$dmarc\n", $record['signature']
                )) {
                return [];
            }
            $items = [];
            foreach (['SPF' => $spf, 'DMARC' => $dmarc] as $name => $status) {
                if ($status !== 'unknown') {
                    $items[$name] = [
                        'state' => $status === 'pass' ? 'verified' : 'failed',
                        'detail' => strtoupper($status) . ' na entrega (log local do SpamAssassin, auditoria assinada)',
                    ];
                }
            }
            return $items;
        } catch (Throwable $error) {
            return [];
        }
    }
}
