# MailSecurity for Roundcube

Plugin de indicadores de segurança para mensagens recebidas no Roundcube. Licença MIT.

## Indicadores disponíveis

| Indicador | Função |
| --- | --- |
| SPF | Resultado de autenticação SPF com evidência local assinada |
| DKIM | Resultado assinado ou verificação retroativa |
| DMARC | Resultado assinado ou avaliação retroativa |
| DOMAIN | Consulta de registro do domínio |
| DNSSEC | Validação por resolvedor DNSSEC confiável |
| CRYPT | Avaliação criptográfica atual, incluindo dados SMTP assinados |

Verde: verificado; amarelo: transição ou avaliação inconclusiva; vermelho: falha; cinza: desconhecido. Um indicador verde não garante que uma mensagem seja legítima.

RX separado e extração de curvas do envelope S/MIME/OpenPGP estão planejados, mas ainda não implementados nesta versão.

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

## Docker

Inclua o diretório do plugin na imagem personalizada ou monte-o somente para leitura no diretório plugins do Roundcube. Persista a configuração e monte a chave pública separadamente. Configure o acesso ao resolvedor DNSSEC na rede Docker. Recrie apenas o serviço Roundcube após validar a configuração, seguindo o procedimento do seu Compose. Não é necessário expor portas adicionais.

## Testes

1. Abra uma mensagem no painel de visualização e na tela de leitura.
2. Confira a presença dos indicadores e seus detalhes.
3. Teste mensagens com e sem evidência local válida.
4. Confirme que evidências adulteradas não são aceitas.
5. Verifique os logs do PHP/Roundcube e a conectividade DNS/RDAP.
6. Mensagens acima de 2.105.344 bytes não são avaliadas pelo fluxo atual.

Execute também o teste CLI offline: `php dnssec-config-test.php`.

## Atualização e remoção

Faça backup da configuração e das personalizações locais. Revise as alterações antes de atualizar com git pull --ff-only e execute novamente a verificação SHA384SUMS e php -l. Para desativar, retire mailsecurity da lista de plugins. Remova o diretório somente depois de confirmar que não contém configurações necessárias.

## Segurança e privacidade

O plugin não bloqueia mensagens e não substitui antispam, antivírus ou validação no MTA. Consultas DNS/RDAP podem revelar domínios consultados aos serviços correspondentes. Não publique mensagens reais, chaves privadas, credenciais ou dados de produção em issues.

## Licença

[MIT](LICENSE). Componentes externos permanecem sujeitos às respectivas licenças.
