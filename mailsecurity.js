(function () {
    'use strict';

    const indicators = [
        ['SPF', 'Autorizacao do servidor remetente'],
        ['DKIM', 'Assinatura digital da mensagem'],
        ['DMARC', 'Alinhamento da autenticacao'],
        ['DOMAIN', 'Registro do dominio'],
        ['DNSSEC', 'Validacao criptografica DNS'],
        ['RX', 'Criptografia do transporte de entrada'],
        ['CRYPT', 'Criptografia do conteudo da mensagem']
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

            badge.title = item[1] + ': ' + detail
                + (checkedDate ? '; conferido em ' + checkedDate : '');

            badge.setAttribute(
                'aria-label',
                item[0] + ': ' + detail
            );

            const icon = document.createElement('span');

            icon.className = 'mailsecurity-icon';
            icon.textContent = states[state];

            if (state === 'verified') {
                const lock = document.createElement('span');
                lock.className = 'mailsecurity-lock';
                lock.setAttribute('aria-hidden', 'true');
                badge.appendChild(lock);
            }

            const label = document.createElement('span');

            label.textContent = item[0];

            badge.appendChild(icon);
            badge.appendChild(label);
            if (checkedDate) {
                const stamp = document.createElement('span');
                stamp.className = 'mailsecurity-date';
                stamp.textContent = checkedDate;
                stamp.setAttribute('aria-label', 'Conferido em ' + checkedDate);
                badge.appendChild(stamp);
            }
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
