# MailSecurity for Roundcube

Plugin de indicadores de segurança para mensagens recebidas no Roundcube. Licença MIT.

## Indicadores disponíveis

| Indicador | Função | Especificação |
| --- | --- | --- |
| SPF | Resultado SPF da entrega com evidência local assinada ou histórico auditado | [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html) |
| DKIM | Resultado assinado ou verificação retroativa | [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html) |
| DMARC | Resultado da entrega ou reavaliação atual com DKIM alinhado e política DNSSEC | [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html) |
| DOMAIN | Consulta de registro do domínio via RDAP | [RFC 9082](https://www.rfc-editor.org/rfc/rfc9082.html) / [9083](https://www.rfc-editor.org/rfc/rfc9083.html) |
| DNSSEC | Validação por resolvedor DNSSEC confiável | [RFC 4033–4035](https://www.rfc-editor.org/rfc/rfc4033.html) |
| RX | Criptografia do transporte SMTP recebido, usando evidência local assinada | [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207.html) |
| CRYPT | Evidência de criptografia do conteúdo e detecção de envelopes S/MIME/OpenPGP | [RFC 8551](https://www.rfc-editor.org/rfc/rfc8551.html) / [9580](https://www.rfc-editor.org/rfc/rfc9580.html) |

Verde: verificado; amarelo: transição ou avaliação inconclusiva; vermelho: falha; cinza: desconhecido. Um indicador verde não garante que uma mensagem seja legítima.

Indicadores verdes exibem um cadeado pequeno e a data local em que o servidor conferiu o resultado. Os demais estados não recebem cadeado nem carimbo.

RX e CRYPT são independentes. RX só aprova TLS 1.2/1.3 e uma cifra da lista permitida quando os dados vêm do recibo local assinado pelo servidor. Mensagens antigas não provam o TLS usado no recebimento e ficam desconhecidas.

CRYPT só fica verde quando a evidência local assinada diz que a criptografia do conteúdo foi validada pelo serviço confiável de entrega. A detecção retroativa de um envelope S/MIME/OpenPGP fica amarela porque um MIME declarado não prova que o conteúdo possa ser descriptografado ou que a criptografia seja válida. O plugin não guarda chaves privadas nem descriptografa mensagens. Sem a chave privada do destinatário ou um verificador confiável no servidor, essa validação não é possível.

## Requisitos

- Roundcube com suporte à API de plugins e acesso IMAP ao conteúdo bruto.
- PHP 8.0 ou superior, extensões OpenSSL e cURL, além dos requisitos do próprio Roundcube.
- Git e sha384sum para instalação e verificação.
- Resolvedor DNSSEC validante confiável (por exemplo, Unbound).
- Acesso HTTPS aos serviços RDAP para consultas de domínio.

A compatibilidade com versões específicas do Roundcube ainda precisa de testes independentes.

## Instalação

Identifique o diretório real do Roundcube e substitua o exemplo abaixo. Execute com uma conta autorizada a instalar plugins:

```sh
RC=/var/www/roundcube
cd "$RC/plugins"
git clone https://github.com/c3bitar/mailsecurity.git mailsecurity
cd mailsecurity
sha384sum -c SHA384SUMS
find . -name '*.php' -exec php -l {} \;
```

Se o repositório ainda estiver privado, será necessária autenticação GitHub autorizada. Não prossiga se a verificação de integridade ou a sintaxe falhar.

No arquivo de configuração ativo do Roundcube (normalmente config/config.inc.php ou /etc/roundcube/config.inc.php), adicione mailsecurity à lista existente de plugins, sem remover os demais:

```php
$config['plugins'][] = 'mailsecurity';
```

O código deve ser legível pelo usuário do PHP, mas não gravável pelo processo web. Não use chmod 777.

## Configuração DNSSEC

Não há IP fixo no código. Configure explicitamente um resolvedor DNSSEC validante confiável, acessível a partir do servidor PHP ou container. A configuração ativa do Roundcube tem prioridade sobre as variáveis de ambiente:

```php
$config['mailsecurity_dns_resolver'] = 'unbound'; // nome do serviço Docker, hostname ou IP
$config['mailsecurity_dns_port'] = 53;
```

Se preferir variáveis de ambiente, não defina essas chaves (ou deixe-as como null):

```dotenv
MAILSECURITY_DNS_RESOLVER=unbound
MAILSECURITY_DNS_PORT=53
```

Consulte [.env.example](.env.example) e [config.inc.php.dist](config.inc.php.dist). O nome do serviço Docker é resolvido automaticamente pela rede do container. Para usar o primeiro nameserver do arquivo /etc/resolv.conf, configure explicitamente o valor `system` **somente** se souber que o resolvedor é confiável, valida DNSSEC e preserva o bit AD. Sem um resolvedor configurado ou com configuração inválida, não há consulta DNSSEC e a indicação permanece inconclusiva. Não há fallback para DNS público ou descoberta automática de uma fonte desconhecida.

O plugin não carrega arquivos .env diretamente: exporte as variáveis no processo PHP ou injete-as no serviço Docker via environment/env_file. No PHP-FPM, permita explicitamente as variáveis no pool se clear_env estiver ativo. Não exponha o resolvedor à internet.

Exemplo de fragmento do Compose (adapte os nomes ao seu projeto existente):

```yaml
services:
  roundcube:
    environment:
      MAILSECURITY_DNS_RESOLVER: unbound
      MAILSECURITY_DNS_PORT: "53"
```

Os serviços Roundcube e Unbound devem compartilhar uma rede. Não é necessário mapear portas DNS no host.

## Evidência local assinada

O modo completo depende de integração adicional no servidor de e-mail, não fornecida por este repositório. Sem essa integração, apenas verificações retroativas disponíveis serão realizadas. A verificação DKIM retroativa também depende de um serviço externo no socket Unix crypto/retroactive-runtime/dkim.sock (não fornecido pelo repositório): recebe tamanho de 4 bytes em ordem de rede seguido da mensagem bruta e devolve uma resposta JSON em uma linha. Sem esse serviço, DKIM retroativo permanece inconclusivo.

Instale a chave pública ECDSA P-384 (secp384r1) do assinador confiável em crypto/security-p384.pem. Nunca copie a chave privada para o Roundcube ou GitHub.

O assinador deve remover cabeçalhos locais fornecidos por remetentes externos e produzir X-Local-MailSecurity (JSON codificado em Base64) e X-Local-MailSecurity-Signature (assinatura ECDSA SHA-384 em Base64). Consulte crypto/message_verify.php para o esquema exato, normalização LF, digest SHA-384 da mensagem sem os cabeçalhos de evidência, vínculo com a conta destinatária e tratamento dos cabeçalhos LMTP. Os campos obrigatórios incluem schema, purpose, account, digest, spf, dkim, dmarc, tls, curve, cipher, domain e content_crypto. Não fabrique evidência ausente.

## SPF e DMARC em mensagens antigas

O SPF verifica a autorização do IP SMTP pelo domínio do envelope (MAIL FROM). Esse domínio pode diferir tanto do remetente visível quanto do domínio assinante DKIM. O plugin identifica o domínio do Return-Path sem exigir alinhamento com DKIM. Uma política SPF única e atual, confirmada por DNSSEC, aparece como inconclusiva/amarela: a consulta não avalia o IP SMTP original. Verde ou vermelho só vêm de um resultado de entrega confiável e assinado pelo servidor ou de um recibo histórico auditado.

A mesma avaliação é usada ao abrir mensagens em qualquer pasta, inclusive Enviadas. Uma cópia enviada só recebe um resultado SPF verde/vermelho se houver evidência confiável da avaliação feita durante a entrega; a publicação atual do SPF, sozinha, não comprova a aceitação da mensagem pelo servidor destinatário.

Na ausência de resultado histórico, a reavaliação DMARC exige DKIM válido, um único From com domínio idêntico ao assinante verificado e uma política direta e inequívoca em `_dmarc` confirmada pelo resolvedor DNSSEC configurado. O detalhe distingue a reavaliação atual do resultado na entrega. A implementação é conservadora e não infere alinhamento relaxado, política herdada ou autorização do IP a partir de cabeçalhos da mensagem. Uma política `p=reject` orienta o tratamento das falhas de autenticação.

### Importação opcional de resultados antigos do SpamAssassin

Para uma mensagem original de um Maildir administrado localmente, o operador pode arquivar resultados históricos de um log confiável do spamd. É uma operação administrativa offline. O Roundcube não recebe acesso aos logs nem à chave privada. Nunca use uma mensagem fornecida por terceiros como prova da entrega. O arquivo, a data de entrega, o servidor de verificação e a associação à conta devem ter procedência confirmada pelo operador. A correlação com logs não constitui uma assinatura da época do recebimento.

A ferramenta `tools/archive_spamd.py` requer Python 3.10+, OpenSSL, o socket local de verificação DKIM e um log de texto com o formato suportado. Confira o resultado da entrega no log antes da importação. A ferramenta valida o domínio DKIM, a cobertura do Message-ID, os horários e os símbolos registrados. Recusa correspondências ausentes ou duplicadas e só importa resultados PASS explícitos e sem conflito. O administrador deve verificar se não há duplicatas em outros arquivos rotacionados. Um PASS de HELO não equivale a um PASS de MAIL FROM.

O comando `archive_spamd.py` processa uma mensagem por chamada. Para a fila diária existe também `tools/archive_spamd_batch.py`: ele consulta Maildir e logs locais, faz no máximo uma verificação por intervalo e guarda o estado de tentativas em SQLite. O banco contém hashes de conta+Message-ID, estado, tentativas e códigos/resumos seguros de erro; não guarda conteúdo de mensagens nem endereços legíveis. Falhas transitórias de DKIM podem ser tentadas no máximo três vezes, com um dia entre tentativas. Os recibos assinados continuam sendo o índice dos resultados concluídos. Uma repetição válida é ignorada antes da validação DKIM e da leitura do log. Recibos inválidos ou conflitantes interrompem a execução sem substituição.

Na VPS, os limites editáveis ficam em `/opt/mail-docker/production-mailsecurity/offline-checker/.env`, fora do diretório web. `OFFLINE_MAX_PER_DAY` aceita valores de 1 a 500 e o padrão é 500; `OFFLINE_INTERVAL_SECONDS=173` espaça uma verificação por vez em cerca de 2 min 53 s; `OFFLINE_IDLE_INTERVAL_SECONDS=3600` reduz a consulta da fila a uma vez por hora quando não há candidatos. O teto diário vale para todas as contas juntas. Após editar o `.env`, reinicie `mailsecurity-offline-check.service` para aplicar os valores. O conferidor não abre conexão SMTP nem envia mensagens. Ele usa um socket local de verificação DKIM e recibos assinados.

Use uma chave P-384 exclusiva da auditoria, guarde-a fora do servidor web com permissão 0600 e instale apenas a chave pública. A VPS aceita a chave histórica `crypto/history-p384.pem` e a chave do conferidor automático `crypto/history-automation.pub`. A chave privada automática fica em `/opt/mail-docker/production-mailsecurity/offline-checker/history-p384.key`, acessível apenas ao serviço root. Exemplo com caminhos definidos pelo administrador em um terminal protegido

```sh
python3 tools/archive_spamd.py --message "$ORIGINAL" --account "$ACCOUNT" \
  --log "$SPAMD_LOG" --key "$AUDIT_PRIVATE_KEY" \
  --dkim-socket "$DKIM_SOCKET" --output "$PRIVATE_STAGING_DIR" \
  --history "$PUBLISHED_HISTORY_DIR"
```

Instale o recibo JSON com extensão `.receipt` em `crypto/delivery-history/` preservando o nome. Proteja o diretório contra escrita pelo PHP e mantenha a leitura disponível para exibir o recibo. O recibo assinado liga os resultados à conta normalizada e ao conteúdo integral da mensagem com quebras de linha LF. Não armazena o endereço, o identificador da mensagem, o texto ou os anexos. Evidências locais presentes, mesmo inválidas, impedem a substituição por recibos históricos. Uma importação não modifica o Maildir.

## Docker

Inclua o diretório do plugin na imagem personalizada ou monte-o somente para leitura no diretório plugins do Roundcube. Persista a configuração e monte a chave pública separadamente. Configure o acesso ao resolvedor DNSSEC na rede Docker. Recrie apenas o serviço Roundcube após validar a configuração, seguindo o procedimento do seu Compose. Não é necessário expor portas adicionais.

## Testes

1. Abra uma mensagem no painel de visualização e na tela de leitura.
2. Confira a presença dos indicadores e seus detalhes.
3. Teste mensagens com e sem evidência local válida.
4. Confirme que evidências adulteradas não são aceitas.
5. Verifique os logs do PHP/Roundcube e a conectividade DNS/RDAP.
6. Mensagens acima de 2.105.344 bytes não são avaliadas pelo fluxo atual.

Execute os testes offline na raiz do repositório

```sh
php dnssec-config-test.php
php tests/auth-test.php
php tests/crypt-test.php
python3 -B -m unittest discover -s tests -v
```

## Atualização e remoção

Faça backup da configuração e das personalizações locais. Revise as alterações antes de atualizar com git pull --ff-only e execute novamente a verificação SHA384SUMS e php -l. Para desativar, retire mailsecurity da lista de plugins. Remova o diretório somente depois de confirmar que não contém configurações necessárias.

## Segurança e privacidade

O plugin não bloqueia mensagens e não substitui antispam, antivírus ou validação no MTA. Consultas DNS/RDAP podem revelar domínios consultados aos serviços correspondentes. Não publique mensagens reais, chaves privadas, credenciais ou dados de produção em issues.

## Licença

[MIT](LICENSE). Componentes externos permanecem sujeitos às respectivas licenças.
