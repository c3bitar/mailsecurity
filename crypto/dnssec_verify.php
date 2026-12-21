<?php

declare(strict_types=1);

final class MailSecurityDNSSEC
{
    private static array $cache = [];
    private static ?string $endpoint = null;

    // The administrator explicitly identifies a trusted validating resolver.
    // Never infer trust from an arbitrary DNS server or from email headers.
    public static function configure($resolver = null, $port = null): void
    {
        $resolver = $resolver ?? getenv('MAILSECURITY_DNS_RESOLVER');
        $port = $port ?? getenv('MAILSECURITY_DNS_PORT');
        self::$endpoint = self::endpoint($resolver, $port);
        self::$cache = [];
    }

    public static function endpoint($resolver, $port = null): ?string
    {
        if (!is_string($resolver) || trim($resolver) === '') {
            return null;
        }

        $host = trim($resolver);
        if ($host === 'system') {
            // Explicit opt-in: only use this when the system resolver
            // is known to perform DNSSEC validation and preserve AD.
            $config = @file_get_contents('/etc/resolv.conf', false, null, 0, 16384);
            if (!is_string($config) || !preg_match(
                '/^\s*nameserver[ \t]+([^\s#;]+)/m',
                $config,
                $match
            ) || !filter_var($match[1], FILTER_VALIDATE_IP)) {
                return null;
            }
            $host = $match[1];
        }

        if ($port === null || $port === false || $port === '') {
            $port = 53;
        }

        if ((!is_string($port) && !is_int($port))
            || filter_var($port, FILTER_VALIDATE_INT, [
                'options' => ['min_range' => 1, 'max_range' => 65535]
            ]) === false) {
            return null;
        }

        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $host = '[' . $host . ']';
        } elseif (!filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            if (strlen($host) > 253 || !filter_var(
                $host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME
            )) {
                return null;
            }
        }

        return 'udp://' . $host . ':' . (int) $port;
    }

    private static function result(
        string $state,
        string $detail
    ): array {
        return [
            'state' => $state,
            'detail' => $detail
        ];
    }

    public static function verify(
        string $domain
    ): array {
        $domain = strtolower(trim($domain));

        if (isset(self::$cache[$domain])) {
            return self::$cache[$domain];
        }

        $unknown = self::result(
            'transition',
            'DNSSEC: verificacao inconclusiva'
        );

        if (
            strlen($domain) > 253 ||
            !str_contains($domain, '.') ||
            !filter_var(
                $domain,
                FILTER_VALIDATE_DOMAIN,
                FILTER_FLAG_HOSTNAME
            ) ||
            filter_var($domain, FILTER_VALIDATE_IP)
        ) {
            return $unknown;
        }

        if (self::$endpoint === null) {
            return self::result(
                'transition',
                'DNSSEC: resolvedor validante confiavel nao configurado'
            );
        }

        $reply = self::query($domain, 6);
        if ($reply === null) {
            return $unknown;
        }

        return self::$cache[$domain] = self::parse($reply[0], $reply[1], $domain);
    }

    private static function query(string $domain, int $type): ?array
    {
        if (self::$endpoint === null) {
            return null;
        }
        try {
            $id = random_int(0, 65535);

            $query = pack(
                'nnnnnn',
                $id,
                0x0120,
                1,
                0,
                0,
                1
            );

            foreach (explode('.', $domain) as $label) {
                $query .= chr(strlen($label)) . $label;
            }

            $query .= "\x00" . pack('nn', $type, 1);

            // EDNS, tamanho UDP 1232, bit DNSSEC DO.
            $query .= "\x00" . pack(
                'nnNn',
                41,
                1232,
                0x8000,
                0
            );

            $socket = @stream_socket_client(
                self::$endpoint,
                $errno,
                $error,
                1
            );

            if ($socket === false) {
                return null;
            }

            try {
                stream_set_timeout($socket, 2);

                if (fwrite($socket, $query) !== strlen($query)) {
                    return null;
                }

                $response = fread($socket, 65535);
            } finally {
                fclose($socket);
            }

            if (
                !is_string($response) ||
                strlen($response) < 12
            ) {
                return null;
            }

            return [$response, $id];
        } catch (Throwable $error) {
            return null;
        }
    }

    /** Only positive, DNSSEC-authenticated TXT answers for the queried owner. */
    public static function authenticatedTxt(string $owner): array
    {
        $owner = strtolower($owner);
        $domain = preg_replace('/^_dmarc\./', '', $owner);
        if (strlen($owner) > 253 || !str_contains($domain, '.')
            || !filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
            || filter_var($domain, FILTER_VALIDATE_IP)) {
            return [];
        }
        $reply = self::query($owner, 16);
        return $reply === null ? [] : self::parseTxt($reply[0], $reply[1], $owner);
    }

    public static function parseTxt(string $packet, int $id, string $owner): array
    {
        $reply = self::parseResponse($packet, $id, $owner, 16);
        return $reply['records'] ?? [];
    }

    private static function readName(
        string $packet,
        int &$offset
    ): string {
        $labels = [];
        $cursor = $offset;
        $jumped = false;
        $visited = [];

        for ($i = 0; $i < 128; $i++) {
            if (
                $cursor >= strlen($packet) ||
                isset($visited[$cursor])
            ) {
                throw new RuntimeException('DNS name');
            }

            $visited[$cursor] = true;
            $length = ord($packet[$cursor++]);

            if ($length === 0) {
                if (!$jumped) {
                    $offset = $cursor;
                }

                return strtolower(
                    implode('.', $labels)
                );
            }

            if (($length & 0xc0) === 0xc0) {
                if ($cursor >= strlen($packet)) {
                    throw new RuntimeException('DNS pointer');
                }

                $target = (($length & 0x3f) << 8)
                    | ord($packet[$cursor++]);

                if (!$jumped) {
                    $offset = $cursor;
                }

                $jumped = true;
                $cursor = $target;
                continue;
            }

            if (
                $length > 63 ||
                $cursor + $length > strlen($packet)
            ) {
                throw new RuntimeException('DNS label');
            }

            $label = substr($packet, $cursor, $length);
            if (str_contains($label, '.')) {
                throw new RuntimeException('DNS label separator');
            }
            $labels[] = $label;

            $cursor += $length;
        }

        throw new RuntimeException('DNS name limit');
    }

    public static function parse(
        string $packet,
        int $id,
        string $domain
    ): array {
        return self::parseResponse($packet, $id, $domain, 6);
    }

    private static function parseResponse(
        string $packet,
        int $id,
        string $domain,
        int $type
    ): array {
        $unknown = self::result(
            'transition',
            'DNSSEC: resposta inconclusiva'
        );

        try {
            if (strlen($packet) < 12) {
                return $unknown;
            }

            $h = unpack(
                'nid/nflags/nqd/nan/nns/nar',
                substr($packet, 0, 12)
            );

            if (
                $h['id'] !== $id ||
                !($h['flags'] & 0x8000) ||
                ($h['flags'] & 0x0200) ||
                ($h['flags'] & 0x7800) ||
                ($h['flags'] & 0x0010) ||
                $h['qd'] !== 1
            ) {
                return $unknown;
            }

            $offset = 12;

            $question = self::readName(
                $packet,
                $offset
            );

            if (
                $question !== strtolower($domain) ||
                substr($packet, $offset, 4)
                    !== pack('nn', $type, 1)
            ) {
                return $unknown;
            }

            $offset += 4;

            $rcode = $h['flags'] & 15;
            $authenticated = (bool) (
                $h['flags'] & 0x0020
            );

            $total = $h['an'] + $h['ns'] + $h['ar'];

            if ($total > 512) {
                return $unknown;
            }

            $positive = false;
            $records = [];
            $ede = [];

            for ($i = 0; $i < $total; $i++) {
                $owner = self::readName(
                    $packet,
                    $offset
                );

                if ($offset + 10 > strlen($packet)) {
                    return $unknown;
                }

                $rr = unpack(
                    'ntype/nclass/Nttl/nlength',
                    substr($packet, $offset, 10)
                );

                $offset += 10;
                $end = $offset + $rr['length'];

                if ($end > strlen($packet)) {
                    return $unknown;
                }

                if (
                    $i < $h['an'] &&
                    $rr['type'] === $type &&
                    $rr['class'] === 1 &&
                    $owner === strtolower($domain)
                ) {
                    $positive = true;
                    if ($type === 16) {
                        $txt = '';
                        for ($pos = $offset; $pos < $end; $pos += $len) {
                            $len = ord($packet[$pos++]);
                            if ($pos + $len > $end) {
                                return $unknown;
                            }
                            $txt .= substr($packet, $pos, $len);
                        }
                        $records[] = $txt;
                    }
                }

                if (
                    $rr['type'] === 41 &&
                    $i >= $h['an'] + $h['ns']
                ) {
                    $pos = $offset;

                    while ($pos + 4 <= $end) {
                        $opt = unpack(
                            'ncode/nlength',
                            substr($packet, $pos, 4)
                        );

                        $pos += 4;

                        if ($pos + $opt['length'] > $end) {
                            return $unknown;
                        }

                        if (
                            $opt['code'] === 15 &&
                            $opt['length'] >= 2
                        ) {
                            $value = unpack(
                                'ncode',
                                substr($packet, $pos, 2)
                            );

                            $ede[] = $value['code'];
                        }

                        $pos += $opt['length'];
                    }
                }

                $offset = $end;
            }

            if (
                $rcode === 0 &&
                $authenticated &&
                $positive
            ) {
                if ($type === 16) {
                    return ['records' => $records];
                }
                return self::result(
                    'verified',
                    'DNSSEC: assinatura validada pelo resolvedor configurado'
                );
            }

            if ($rcode === 2) {
                $failures = [
                    6 => 'cadeia DNSSEC invalida',
                    7 => 'assinatura expirada',
                    8 => 'assinatura ainda nao valida',
                    9 => 'DNSKEY ausente',
                    10 => 'RRSIG ausente',
                    11 => 'chave sem Zone Key Bit',
                    12 => 'NSEC ausente'
                ];

                foreach ($ede as $code) {
                    if (isset($failures[$code])) {
                        return self::result(
                            'failed',
                            'DNSSEC: ' . $failures[$code]
                            . '; EDE ' . $code
                        );
                    }
                }

                return self::result(
                    'transition',
                    'DNSSEC: SERVFAIL sem falha criptografica comprovada'
                );
            }

            return self::result(
                'transition',
                'DNSSEC: assinatura nao comprovada'
            );

        } catch (Throwable $error) {
            return $unknown;
        }
    }
}
