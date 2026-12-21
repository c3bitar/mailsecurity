(function () {
    'use strict';

    const indicators = [
        ['SPF', 'Autorizacao do servidor remetente', [
            ['RFC 7208', 'https://www.rfc-editor.org/rfc/rfc7208.html']
        ]],
        ['DKIM', 'Assinatura digital da mensagem', [
            ['RFC 6376', 'https://www.rfc-editor.org/rfc/rfc6376.html']
        ]],
        ['DMARC', 'Alinhamento da autenticacao', [
            ['RFC 9989', 'https://www.rfc-editor.org/rfc/rfc9989.html']
        ]],
        ['DOMAIN', 'Registro do dominio', [
            ['RFC 9082', 'https://www.rfc-editor.org/rfc/rfc9082.html'],
            ['9083', 'https://www.rfc-editor.org/rfc/rfc9083.html']
        ]],
        ['DNSSEC', 'Validacao criptografica DNS', [
            ['RFC 4033–4035', 'https://www.rfc-editor.org/rfc/rfc4033.html']
        ]],
        ['RX', 'Criptografia do transporte de entrada', [
            ['RFC 3207', 'https://www.rfc-editor.org/rfc/rfc3207.html']
        ]],
        ['CRYPT', 'Criptografia do conteudo da mensagem', [
            ['RFC 8551', 'https://www.rfc-editor.org/rfc/rfc8551.html'],
            ['9580', 'https://www.rfc-editor.org/rfc/rfc9580.html']
        ]]
    ];

    const states = {
        verified: '\u2713',
        transition: '!',
        failed: '\u2715',
        unknown: '\u2212'
    };

    function formatCheckedDate(value) {
        const date = new Date(value);
        if (!value || Number.isNaN(date.getTime())) {
            return '';
        }

        return new Intl.DateTimeFormat('pt-BR', {
            day: '2-digit',
            month: '2-digit',
            year: 'numeric'
        }).format(date);
    }

    function render() {
        if (!window.rcmail || !rcmail.env) {
            return;
        }

        if (!['show', 'preview'].includes(
            rcmail.env.action
        )) {
            return;
        }

        const anchor =
            document.querySelector('#message-header') ||
            document.querySelector('#messageheader') ||
            document.querySelector('.message-header');

        if (!anchor || !anchor.parentNode) {
            return;
        }

        let panel = document.getElementById(
            'mailsecurity-panel'
        );

        if (!panel) {
            panel = document.createElement('div');

            panel.id = 'mailsecurity-panel';

            panel.setAttribute(
                'aria-label',
                'Verificacao de seguranca da mensagem'
            );

            anchor.parentNode.insertBefore(
                panel, anchor
            );
        }

        const evidence =
            rcmail.env.mailsecurity_indicators || {};

        panel.replaceChildren();

        indicators.forEach(function (item) {
            const record = evidence[item[0]] || {};

            const state =
                Object.prototype.hasOwnProperty.call(
                    states, record.state
                )
                ? record.state
                : 'unknown';

            const detail =
                typeof record.detail === 'string'
                ? record.detail
                : 'Evidencia nao verificada';
            const checkedDate = state === 'verified'
                ? formatCheckedDate(record.checked_at)
                : '';

            const badge = document.createElement('span');

            badge.className =
                'mailsecurity-indicator ' + state;

            const rfcDescription = item[2].map(function (reference) {
                return reference[0];
            }).join(' / ');

            badge.title = item[1] + ': ' + detail + '; ' + rfcDescription
                + (checkedDate ? '; conferido em ' + checkedDate : '');

            badge.setAttribute(
                'aria-label',
                item[0] + ': ' + detail + '; ' + rfcDescription
            );

            const heading = document.createElement('span');
            heading.className = 'mailsecurity-heading';

            const icon = document.createElement('span');

            icon.className = 'mailsecurity-icon';
            icon.textContent = states[state];

            if (state === 'verified') {
                const lock = document.createElement('span');
                lock.className = 'mailsecurity-lock';
                lock.setAttribute('aria-hidden', 'true');
                heading.appendChild(lock);
            }

            const label = document.createElement('span');

            label.textContent = item[0];

            heading.appendChild(icon);
            heading.appendChild(label);
            if (checkedDate) {
                const stamp = document.createElement('span');
                stamp.className = 'mailsecurity-date';
                stamp.textContent = checkedDate;
                stamp.setAttribute('aria-label', 'Conferido em ' + checkedDate);
                heading.appendChild(stamp);
            }

            badge.appendChild(heading);

            const references = document.createElement('span');
            references.className = 'mailsecurity-rfc';
            item[2].forEach(function (reference, index) {
                if (index > 0) {
                    references.appendChild(
                        document.createTextNode(' / ')
                    );
                }
                const link = document.createElement('a');
                link.href = reference[1];
                link.target = '_blank';
                link.rel = 'noopener noreferrer';
                link.textContent = reference[0];
                link.setAttribute('aria-label', reference[0] + ' (RFC Editor)');
                references.appendChild(link);
            });
            badge.appendChild(references);

            panel.appendChild(badge);
        });
    }

    if (window.rcmail) {
        rcmail.addEventListener('init', render);
    }

    if (document.readyState === 'loading') {
        document.addEventListener(
            'DOMContentLoaded', render
        );
    } else {
        render();
    }
})();
