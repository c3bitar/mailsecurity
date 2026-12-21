<?php

class mailsecurity extends rcube_plugin
{
    public $task = 'mail';

    private $results = [];

    public function init()
    {
        $this->include_script('mailsecurity.js');
        $this->include_stylesheet('mailsecurity.css');

        $this->add_hook(
            'message_headers_output',
            [$this, 'security_indicators']
        );
    }

    public function security_indicators($args)
    {
        $rcmail = rcmail::get_instance();

        require_once __DIR__ .
            '/crypto/indicator_policy.php';

        MailSecurityDNSSEC::configure(
            $rcmail->config->get('mailsecurity_dns_resolver'),
            $rcmail->config->get('mailsecurity_dns_port')
        );

        $result = MailSecurityIndicatorPolicy::unknown();

        try {
            if (!in_array(
                $rcmail->action,
                ['show', 'preview'],
                true
            )) {
                return $args;
            }

            $uid = (int) ($args['uid'] ?? 0);
            $folder = $args['folder'] ?? '';

            $account = strtolower(trim(
                (string) $rcmail->user->get_username()
            ));

            if (
                $uid <= 0 ||
                !is_string($folder) ||
                $folder === '' ||
                $account === ''
            ) {
                return $args;
            }

            $key = hash(
                'sha384',
                $account . "\0" .
                $folder . "\0" . $uid
            );

            if (isset($this->results[$key])) {
                $result = $this->results[$key];

            } else {
                $storage = $rcmail->get_storage();

                $headers = $args['headers'] ?? null;

                $size = (int) (
                    $headers->size ?? 0
                );

                if (
                    $size > 0 &&
                    $size <= 2105344 &&
                    $storage->get_folder() === $folder
                ) {
                    $raw = $storage->get_raw_body(
                        $uid
                    );

                    if (
                        is_string($raw) &&
                        strlen($raw) <= 2105344
                    ) {
                        $result =
                            MailSecurityIndicatorPolicy::evaluate(
                                $raw,
                                $account
                            );
                    }
                }

                $this->results[$key] = $result;
            }

        } catch (Throwable $error) {
            $result =
                MailSecurityIndicatorPolicy::unknown();
        }

        $checkedAt = gmdate('Y-m-d\\TH:i:s\\Z');
        foreach ($result as &$indicator) {
            if (($indicator['state'] ?? '') === 'verified') {
                $indicator['checked_at'] = $checkedAt;
            }
        }
        unset($indicator);

        $rcmail->output->set_env(
            'mailsecurity_indicators',
            $result
        );

        return $args;
    }
}
