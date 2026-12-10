# geas

Scanner web **por templates** para CTF e pentest autorizado — o melhor do **nikto** + **nuclei** num só lugar, em Python puro (stdlib), rodando igual em **Linux e Windows**.

Em uma passada ele:

- faz **spider** no alvo e acha URLs, parâmetros e formulários;
- **minera parâmetros escondidos** (estilo Arjun): testa ~100 nomes comuns (`id`, `page`, `file`, `q`…) em cada endpoint e descobre parâmetros que não aparecem em link nenhum — ex: acha o `id` em `/index.php?id=` e já o manda pros testes de SQLi/XSS/LFI;
- detecta **catch-all / soft-404** (alvo que responde 200 pra qualquer caminho) e filtra o ruído em vez de despejar centenas de falsos positivos;
- roda uma **engine de templates JSON** (igual nuclei) que mostra **a parte vulnerável e sobre o quê** — XSS, SQLi (MySQL/Postgres/MSSQL/Oracle/SQLite), LFI, RCE, SSTI, SSRF, CRLF, open redirect, CORS, host header injection, CVEs, arquivos expostos, misconfig de headers/cookies/métodos — com severidade, tipo, CVE e referência;
- tem um **módulo de XSS dedicado e inteligente**: detecta o **contexto da reflexão** (HTML, atributo, `<script>`, comentário), vê **quais caracteres passam sem encode** e diz **o payload exato** que quebra o contexto;
- faz **scan de DOM XSS / HTML injection client-side** (source → sink): casa fontes de input (`location.*`, `document.URL/cookie`, `window.name`, `prompt()`, `confirm()`…) com sinks (`innerHTML`, `document.write`, `eval`, `insertAdjacentHTML`…) nos scripts — pega até o clássico `prompt()` → `innerHTML` sem sanitizar; e **procura segredos/credenciais** (AWS, Google, Slack, Stripe, GitHub, JWT, chaves privadas) nos arquivos **JS** e inline;
- aponta **candidatos a IDOR** (parâmetros que são referência direta a objeto) com o que testar;
- com `--test`, faz um **passe ativo de confirmação/exploração** sobre tudo que achou — roda `id`/`uname`/`whoami` no RCE, lê `/etc/passwd` no LFI, diff booleano no SQLi, reconfirma SLEEP no time-based, troca o `id` por vizinhos no IDOR, reenvia o payload no XSS/HTML injection, lê o conteúdo dos arquivos expostos, etc. — e marca cada achado como **CONFIRMADO / PROVÁVEL / NÃO CONFIRMADO / MANUAL**;
- faz **brute de diretórios/arquivos** com wordlist (embutida ou sua);
- faz **fingerprint de tecnologia** e extrai **comentários HTML** (vazam dicas/flags em CTF);
- exporta **relatório em JSON** e sugere os **próximos comandos** (sqlmap, ffuf, nuclei, nikto, git-dumper).

> ⚠️ Use **somente** contra alvos que você tem autorização para testar (CTF, laboratórios, pentest com escopo).

## Por que templates?

A lógica das checagens mora em `templates/*.json`, **separada do código**. Você alimenta vulns/CVEs novos criando um arquivo JSON — **sem reescrever o `geas.py`**. É o modelo do nuclei, mas em JSON e mais simples.

```
geas.py
templates/        # ~35 templates, alimentáveis
  cve/            # Apache 2.4.49/2.4.50, Spring Actuator, PHPUnit eval-stdin (RCE), ...
  exposures/      # .git, .env, phpinfo, .DS_Store, .svn, GraphQL introspection, actuator heapdump, WP user enum
  fuzz/           # xss (reflected + attribute breakout), html-injection, sqli (erro/time/sqlite),
                  #   lfi (unix/win/wrappers), ssti, cmd injection, ssrf, crlf, open redirect
  misconfig/      # dir listing, CORS (reflected/credentials), host header injection, métodos perigosos,
                  #   headers ausentes (HSTS/CSP/X-Content-Type-Options/X-Frame-Options), cookie sem HttpOnly
wordlists/
  common.txt      # wordlist de brute (foco CTF)
```

Além dos templates, o `geas` tem três módulos no código (não dá pra expressar só com matcher de resposta): **analisador de contexto de XSS**, **scan de DOM XSS + segredos em JS** e **detector de candidatos a IDOR**.

## Instalação

Nenhuma. Só Python 3.7+.

```bash
git clone <este repo> && cd teste
python3 geas.py --help
```

No Windows: `python geas.py --help`

## Uso

```bash
# scan completo (spider + templates + XSS + brute de dirs)
python3 geas.py http://10.10.10.10/
```

```bash
# modo full (spider mais fundo) e salva JSON
python3 geas.py http://alvo:8080/ --full -o out.json
```

```bash
# HTTPS self-signed (comum em CTF) e autenticado
python3 geas.py https://alvo/ --insecure --cookie 'PHPSESSID=abc' -H 'Authorization: Bearer xxx'
```

```bash
# só o módulo de XSS (contexto + chars que passam)
python3 geas.py http://alvo/ --xss-only
```

```bash
# acha E confirma/explora cada vuln (roda id no RCE, lê /etc/passwd no LFI, troca id no IDOR...)
python3 geas.py http://alvo/ --test
```

```bash
# filtra por tag e severidade
python3 geas.py http://alvo/ --tags cve,lfi,sqli --severity high,critical
```

```bash
# seus próprios templates + wordlist do SecLists, passando pelo Burp
python3 geas.py http://alvo/ -T ./meus-templates \
  -w /usr/share/seclists/Discovery/Web-Content/common.txt --proxy http://127.0.0.1:8080
```

```bash
# ver o que está carregado
python3 geas.py x --list-templates
```

## Broken Authentication: reset de senha via OTP fraco (CWE-307/CWE-640)

Quando brute-forçar a senha direto não dá resultado, a sala/o programa de bounty pode ter um fluxo de **reset de senha por OTP** com código curto (4-6 dígitos) e sem limite de tentativas — aí o espaço de busca é muito menor que o de senha. O geas faz o fluxo inteiro:

```bash
python3 geas.py http://alvo/ --openapi http://alvo/swagger/v1/swagger.json \
  --brute-otp email_alvo@dominio.com --otp-digits 4
```

1. Acha os endpoints de "enviar OTP" e "confirmar reset" na spec (por tag/caminho `.../resets`, `.../otps`) e resolve os nomes dos campos do JSON.
2. Dispara o envio do OTP pro e-mail informado.
3. Adivinha o código (todas as combinações de `--otp-digits` dígitos; 4 dígitos = 10.000 tentativas, 6 dígitos = 1 milhão — ajuste conforme o alvo).
4. Ao achar, confirma o reset com a senha definida em `--new-password` (padrão `Geas!Reset123`).
5. Loga de verdade com essa senha nova e busca os endpoints `current-user`, mostrando o que foi exposto (igual ao `--brute-login`).

**Trava de segurança:** nessa API não existe um passo de "só verificar o OTP" separado do reset — a mesma chamada que confirma o código já troca a senha de verdade. Por isso, **o `--brute-otp` só dispara o envio do OTP e para** nesse ponto, a não ser que você passe `--confirm-reset` explicitamente:

```bash
python3 geas.py http://alvo/ --openapi http://alvo/swagger/v1/swagger.json \
  --brute-otp email_alvo@dominio.com --otp-digits 4 --confirm-reset
```

Isso evita resetar a senha de uma conta real sem querer, principalmente em programas de bug bounty onde isso é um passo intrusivo — use `--confirm-reset` só quando tiver certeza de que pode mudar a senha daquele alvo (lab/CTF autorizado, ou conta de teste no programa).

## Impacto real de um BOLA confirmado (flag em CTF, PII em bug bounty)

Quando `--test` confirma um BOLA, não basta provar que o id vizinho responde: o que importa (sobretudo em bug bounty) é **o que foi exposto**. Então o geas varre uma faixa maior de ids (1 a 30) e procura:

- **flag de CTF** (padrão `ALGO{conteudo}`, como `HTB{...}`) — para laboratórios como HTB Academy;
- **dado sensível real** — email, cartão de crédito, CPF/CNPJ, SSN, IBAN, chave de API, JWT, chave privada — que é o que de fato caracteriza impacto num programa de bug bounty.

Aparece direto no resultado: `FLAG encontrada: HTB{...}` ou `dado sensivel exposto: email: x@y.com; cartao de credito: ...`. Se não achar nada na faixa testada, avisa pra tentar mais ids na mão — confirmar o bug e achar o dado mais sensível são coisas diferentes.

## Broken Authentication: senha fraca e sem rate-limit (CWE-307)

Diferente de BOLA (que é sobre ID), aqui o problema é o próprio login: senha fraca aceita e sem limite de tentativas. O geas acha o endpoint de sign-in sozinho pela spec `--openapi` e testa uma lista de senhas:

```bash
python3 geas.py http://alvo/ --openapi http://alvo/swagger/v1/swagger.json \
  --brute-login email_alvo@dominio.com
```

- `--brute-login EMAIL[,EMAIL2,...]_ou_ARQ` — aceita um e-mail/usuário, uma **lista separada por vírgula** ou um **arquivo (wordlist)** com um usuário/e-mail por linha. Funciona pra brute-force de vários usuários de uma vez, não só um.
- `--brute-passwords ARQ_ou_lista` — mesma regra pra senha: arquivo (wordlist, uma por linha) ou lista separada por vírgula. Sem isso, usa uma lista pequena embutida; numa Pwnbox, prefira o SecLists de verdade: `/opt/useful/seclists/Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt`.
- `--brute-login-path TRECHO` — quando a API tem mais de um endpoint de login (ex: customers vs suppliers), filtra por um trecho do caminho.
- `--brute-max N` — limite de tentativas (padrão 20000).

Ao achar uma credencial válida, o geas **loga de verdade**, pega o JWT da resposta e busca os endpoints `current-user` da própria spec com esse token — mostrando o dado exposto (e rodando a mesma detecção de flag/PII do BOLA) sem você precisar repetir o login na mão.

### Em qualquer API, sem precisar de Swagger/OpenAPI

Nem toda API de bug bounty publica uma spec OpenAPI. Pra isso, aponte o endpoint de login na mão com `--login-url` — `--brute-login`, `--enum-users` e o dump pós-login passam a funcionar sem `--openapi`:

```bash
python3 geas.py http://alvo/ \
  --login-url http://alvo/api/login --login-user-field email --login-pass-field password \
  --brute-login usuarios.txt --brute-passwords senhas.txt \
  --authed-urls http://alvo/api/me,http://alvo/api/orders
```

- `--login-url URL` — endpoint de login absoluto, usado no lugar da autodetecção via `--openapi`.
- `--login-user-field NOME` / `--login-pass-field NOME` — nomes dos campos no corpo JSON (padrão `email`/`password`).
- `--login-method METODO` — método HTTP do login (padrão `POST`).
- `--authed-urls URL[,URL2,...]` — sem `--openapi` pra achar sozinho os endpoints `current-user`, informe na mão quais URLs autenticadas buscar com o token/sessão obtido, em busca de dado sensível/flag.

### Enumeração de usuário/e-mail (CWE-204)

Antes (ou em vez) de gastar tempo tentando senha, vale checar se o próprio login **revela quem tem conta**: muita API responde diferente (status, mensagem, ou até o tempo de resposta) pra "usuário não existe" vs "senha errada". O `--enum-users` testa isso sem precisar acertar senha nenhuma:

```bash
python3 geas.py http://alvo/ --openapi http://alvo/swagger/v1/swagger.json \
  --enum-users emails.txt
# ou, em qualquer API, sem spec:
python3 geas.py http://alvo/ --login-url http://alvo/api/login --enum-users emails.txt
```

- `--enum-users ARQ_ou_lista` — aceita arquivo (um usuário/e-mail por linha) ou lista separada por vírgula, igual `--brute-login`.
- Compara a resposta de cada candidato com a de um usuário inventado; se o status/corpo for diferente (ou o tempo de resposta destoar bastante), marca como `USUARIO/EMAIL EXISTE (provavel)` com referência CWE-204.
- A parte de tempo de resposta é uma heurística (rede instável pode dar falso positivo) — o geas avisa quando ela entra na detecção; confie mais no sinal de resposta diferente.

## Endpoints que exigem autenticacao (401/403)

Quando a API exige token (Bearer JWT, cookie de sessao) em quase tudo, testar sem credencial faz todo endpoint responder a mesma pagina de erro -- e isso gerava ruido (candidatos de IDOR e SQLi falsos). O geas agora detecta a resposta 401/403 na base e:

- **não gera** candidato de IDOR nem roda a bateria de SQLi nesse ponto;
- mostra **uma linha resumida** dizendo quantos endpoints estão protegidos e sugere `-H "Authorization: Bearer <token>"` ou `--cookie`.

Pra testar de verdade uma API autenticada, passe o token:

```bash
python3 geas.py http://alvo/ --openapi http://alvo/swagger/v1/swagger.json --test --sqli \
  -H "Authorization: Bearer SEU_TOKEN_AQUI"
```

## Código-fonte exposto no próprio site (JS/HTML, sem requisição extra)

`geas.py http://alvo/` (o scan normal, sem nenhuma flag especial) já baixa o JS externo e os scripts inline durante o spider — é o mesmo JS que o navegador de qualquer visitante baixaria, nada de extração ativa (sem `.git`, sem backup, sem LFI). Em cima desse JS/HTML já baixado, o geas roda:

- os mesmos **padrões de código inseguro (SAST leve)** do `--source` (`eval`, `innerHTML`/`document.write`, `child_process.exec`, CORS `*`, etc.) — achado tipo `insecure-code`;
- **segredos hardcoded** no JS/HTML (chave de API, senha, connection string) — achado tipo `secret-leak` (isso já existia, mas agora cobre também connection string e senha, não só chave de API/JWT);
- **rotas/caminhos suspeitos citados no JS** (ex: um `fetch('/api/internal/admin/debug')` que não tem link nenhum na página) — achado tipo `route-hint`, severidade baixa, é uma pista pra investigar na mão (dirbrute, `--full`) se está acessível.

Isso aparece no relatório normal, sem precisar de flag nenhuma — é só o que já roda em `run_js_dom_scan`/`chk_secrets_pages` ampliado. **Não é a mesma coisa que `--source`**: aqui só vê o que o servidor manda pro navegador (JS/HTML público); `--source` é pra quando você tem o código-fonte *do lado do servidor* (Python/PHP/Java/...) em mãos.

## Análise estática de código-fonte (`--source`, passiva)

Tudo que foi descrito até aqui é *ativo*: manda requisição pro alvo. Pra quando você tem o código-fonte à mão (repositório do programa de bug bounty, zip de CTF, código baixado) e quer achar vulnerabilidade **sem gerar nenhum tráfego a mais contra o alvo** — evitando WAF/rate-limit/bloqueio de IP —, use `--source`:

```bash
python3 geas.py --source ./caminho/do/codigo
# ou combinado com o scan normal, somando os achados no mesmo relatorio:
python3 geas.py http://alvo/ --source ./caminho/do/codigo --test
```

`--source` é **100% passivo**: só lê arquivos no disco. A única excessão é o SCA (abaixo), que fala com o **OSV.dev** (banco público de vulnerabilidades de dependências) — nunca com o alvo. Cobre quatro coisas:

1. **Segredos/credenciais hardcoded** — chave de API (AWS, Google, Slack, Stripe, GitHub...), chave privada, JWT, senha/secret direto no código, connection string com usuário:senha embutido (`mysql://user:pass@host`, `mongodb://...`).
2. **Padrões de código inseguro (SAST leve)** — por linguagem: `eval`/`exec` (Python, JS, PHP, Ruby), comando de SO sem sanitização (`os.system`, `subprocess(shell=True)`, `child_process.exec`, `Runtime.exec`, `exec.Command`, PHP `system`/`shell_exec`), deserialização insegura (`pickle.loads`, PHP `unserialize`, Java `ObjectInputStream`), SQL montada por concatenação/formatação de string em vez de parametrizada, `include`/`require` com caminho dinâmico em PHP (LFI/RFI), `extract()` de `$_GET`/`$_POST`, sink de XSS (`innerHTML`, `document.write`), CORS liberado pra `*`, `yaml.load` sem `Loader` seguro, modo debug ligado.
3. **Rotas/caminhos suspeitos citados no código** — strings de rota tipo `/admin`, `/debug`, `/internal`, `/actuator`, `/.git`, `/.env`, `backup.sql`, `/swagger`, `/graphql`, etc., que podem não aparecer no crawler HTML mas estão no código — dá pra testar depois com dirbrute/`--full` se estão acessíveis de fora.
4. **Versão de dependências (SCA)** — lê `package.json`, `requirements.txt`, `composer.json`, `go.mod`, `pom.xml` e cruza nome+versão com o **OSV.dev**, mostrando CVEs/IDs conhecidos pra aquela versão exata. Use `--source-no-sca` pra pular essa parte e ficar 100% offline (só o inventário de dependências, sem consultar nada).

Ignora automaticamente `node_modules`, `vendor`, `.venv`, `dist`, `build`, `.git` e pastas de cache/build parecidas. Funciona com ou sem alvo/`--openapi` — sem alvo, roda isolado e sai; com alvo, os achados somam no mesmo relatório dos outros módulos (e no `-o`/`--html` se usados).

## OpenAPI / Swagger (APIs REST)

Para APIs documentadas com Swagger/OpenAPI (comum em .NET, Spring, FastAPI etc.), o crawler de HTML não enxerga nada — não tem `<a href>` pra seguir. O `--openapi` resolve isso:

```bash
python3 geas.py --openapi http://alvo/swagger/v1/swagger.json
```

Sem alvo: só lê a spec e mostra o inventário, agrupado por tag (ex: Authentication, Customers, Roles...), sinalizando:
- **SEM AUTH** — endpoint sem exigir autenticação (API2:2023 Broken Authentication).
- **BOLA?** — endpoint com parâmetro de caminho (`/customers/{id}`), candidato a IDOR/BOLA (API1:2023).

Com alvo, além do inventário, o geas alimenta esses parâmetros de caminho como pontos de injeção de verdade (substituição no path, não na query string) — então **SQLi, fuzz, IDOR e `--test` passam a rodar nos endpoints da API também**, mesmo sem nenhum link HTML:

```bash
python3 geas.py http://alvo/ --openapi http://alvo/swagger/v1/swagger.json --test --sqli
```

Isso cobre o cenário dos módulos de **OWASP API Top 10** (ex: HTB Academy), onde o scanner precisa descobrir e testar os endpoints da API documentada, não só a página HTML.

## Checagens nativas (sem parâmetros)

Rodam sempre, sobre o que o spider coleta. Achados heurísticos saem como **PROVÁVEL**; o que o geas reproduz de fato sai como **CONFIRMADO**.

- **Controle de acesso:** bypass de 401/403 por normalização de caminho (`/admin/.`, `..;/`, `//admin`) e por cabeçalho (`X-Original-URL`, `X-Forwarded-For`).
- **IDOR:** troca de id também em caminho (`/users/N`), comparando com um id inexistente para evitar catch-all.
- **Autenticação e sessão:** JWT com segredo fraco (HS256 recalculado), JWT `alg=none` aceito (CONFIRMADO ao reproduzir), credencial padrão aceita em formulário de login, login em HTTP.
- **CSRF:** formulário POST sem campo de token.
- **XSS armazenado:** grava uma tag em formulários e procura a tag crua em outras páginas (CONFIRMADO).
- **Dados sensíveis:** segredos em qualquer página visitada, não só em JS.
- **Injeção NoSQL:** operador `[$ne]` nos parâmetros.
- **Lógica de negócio e escalonamento:** valor negativo em preço/quantidade; parâmetro de papel (`role`, `isAdmin`) aceitando `admin`. Heurísticas.
- **LLM:** em endpoints de chat (por nome de parâmetro ou caminho): prompt injection (CONFIRMADO quando o modelo obedece), vazamento de system prompt, segredo na resposta, saída com HTML cru. OWASP LLM09 (misinformation) não é automatizável.
- **Subdomain takeover:** subdomínios do mesmo domínio citados nas páginas: sem registro DNS, ou página de provedor sem dono.

A tabela completa de cobertura sai com `--top10`.

## SQLi: análise profunda + comando do sqlmap

Quando há um ponto de injeção com suspeita de SQLi (ou com `--sqli`, em **todos** os pontos), o geas:

1. escolhe um **valor original** que realmente retorne linhas (a URL pode trazer `test`, que não casa com nada);
2. confirma as técnicas: **erro** (E), **booleano** (B), **UNION** (U) e **tempo** (T, só se as outras falharem);
3. descobre o **DBMS** pela mensagem de erro e o **número de colunas** (ORDER BY);
4. acha a **coluna que aparece na resposta** e extrai a **versão do banco** via UNION;
5. monta o **comando completo do sqlmap** já com `-p`, `--dbms`, `--technique` só com as técnicas confirmadas, `--cookie` da sessão e `--tamper` se detectar WAF.

```text
id  (GET, contexto numeric)
   tecnicas erro, booleano, UNION
   dbms     sqlite   colunas 2   waf nao
   versao   3.53.1  (via UNION, sqlite)
   sqlmap (recon):
     sqlmap -u "http://alvo/index.php?id=1" -p id --dbms=sqlite --technique=BEU --level=3 --risk=2 --batch --random-agent --banner --tables
```

Esse comando foi validado de verdade: rodado contra o laboratório, o sqlmap confirmou booleano, error-based e UNION e extraiu o banner `3.53.1`.

```bash
# analisa SQLi em todos os pontos de injecao e gera relatorio com botao "copiar"
python3 geas.py http://alvo/ --sqli --test --html relatorio.html -o relatorio.json
```

- `--html relatorio.html` gera um **relatório HTML** (abre no navegador) com achados, a análise de SQLi e os comandos do sqlmap com botão de copiar.
- `-o relatorio.json` guarda tudo em JSON, incluindo a chave `sqli` com as técnicas, DBMS, colunas e comandos.
- Para testar localmente: `python3 tests/lab_sqli.py` sobe um laboratório com SQL real na porta 8103.

## Como ler a saída

Cada achado sai estilo nuclei — severidade, tipo/CVE, **onde** e a **evidência** (a parte que casou):

```
[CRITICAL] [rce] http://alvo/ping.php?host=%3Bid
        param: host (GET)  payload: ;id
        evidencia: uid=33(www-data) gid=33(www-data)

[HIGH] [lfi] http://alvo/view.php?file=/etc/passwd
        evidencia: root:x:0:0:

[HIGH] [xss] http://alvo/search.php?q=gx..z<>"'`
        evidencia: contexto=html | chars sem encode: <>"'` | CONFIRMADO
```

## Escrevendo um template

Dois tipos. **`http`** testa caminhos fixos (CVEs, arquivos expostos). **`fuzz`** injeta payloads em cada parâmetro que o spider achou.

### Template `http` (probe fixo)

```json
{
  "id": "git-config-exposed",
  "type": "http",
  "info": {
    "name": ".git/config exposto",
    "severity": "high",
    "type": "exposure",
    "cve": null,
    "reference": ["https://github.com/arthaud/git-dumper"],
    "tags": ["exposure", "git"]
  },
  "requests": [
    {
      "method": "GET",
      "path": "/.git/config",
      "matchers_condition": "and",
      "matchers": [
        {"type": "status", "status": [200]},
        {"type": "word", "part": "body", "words": ["[core]"]}
      ],
      "extractors": [{"type": "regex", "part": "body", "regex": ["repositoryformatversion = \\d"]}]
    }
  ]
}
```

### Template `fuzz` (injeta nos parâmetros)

```json
{
  "id": "sqli-error-based",
  "type": "fuzz",
  "vuln_type": "sqli",
  "info": {"name": "SQL Injection (error-based)", "severity": "high", "type": "sqli", "tags": ["sqli"]},
  "payloads": ["'", "\"", "')"],
  "matchers_condition": "or",
  "matchers": [
    {"type": "regex", "part": "body", "regex": ["SQL syntax.*MySQL", "ORA-[0-9]{5}"]}
  ]
}
```

### Referência de matchers

| campo | valores |
|-------|---------|
| `type` | `word`, `regex`, `status`, `time` |
| `part` | `body` (padrão), `header`, `all`, `status` |
| `words` / `regex` | lista de termos/padrões (regex aceita Python `re`) |
| `status` | lista de códigos (ex: `[200, 301]`) |
| `seconds` | para `time`: atraso mínimo (blind time-based) |
| `condition` | `or` (padrão) / `and` entre os `words` do matcher |
| `case_sensitive` | `true`/`false` (padrão false) |
| `negative` | `true` inverte o matcher (ex: header ausente) |
| `matchers_condition` | `or` (padrão) / `and` entre os matchers |

Em templates `fuzz`, use **`{{payload}}`** dentro de `words` para casar o próprio payload refletido (XSS). Em templates `http`, cada request aceita `headers` (ex: `{"Origin": "https://evil"}` pra testar CORS, ou `Host` pra host header injection) e `body` (ex: query GraphQL ou PHP do PHPUnit). Coloque o arquivo em `templates/` (qualquer subpasta) ou passe uma pasta extra com `-T`.

## Opções principais

| flag | o que faz |
|------|-----------|
| `-o, --output` | salva relatório JSON |
| `-w, --wordlist` | wordlist custom pro brute |
| `-T, --templates` | pasta extra de templates (repetível) |
| `--tags` | só templates com estas tags (csv) |
| `--severity` | só estas severidades (csv) |
| `--test` | passe ativo que confirma/explora cada achado (CONFIRMADO/PROVÁVEL/NÃO CONFIRMADO/MANUAL) |
| `--sqli` | analisa SQLi em todos os pontos de injeção (não só os flagados) e monta o comando do sqlmap |
| `--html ARQ` | gera relatório HTML com achados, SQLi e comandos (botão copiar) |
| `--report ARQ.md` | gera rascunho de relatório de bug em Markdown para cada achado **CONFIRMADO** (use com `--test`): título, severidade, local, evidência, verificação, correção sugerida e referências |
| `--top10` | mostra as 20 classes de risco de bug bounty (`assets/top10_2026.json`) e a cobertura real do geas (coberto / parcial / falta), e sai |
| `--no-native` | não roda as checagens nativas (rodam por padrão, sem parâmetros) |
| `--source PASTA` / `--source-no-sca` | análise estática de código-fonte local (100% passiva): segredos hardcoded, SAST leve, rotas suspeitas no código e SCA (versão de dependência x OSV.dev); `--source-no-sca` pula a consulta online |
| `--openapi URL_ou_ARQ` | lê uma spec OpenAPI/Swagger e monta o inventário de endpoints por grupo; com alvo, também alimenta SQLi/IDOR/`--test` nos parâmetros de caminho da API |
| `--brute-login EMAIL[,...]_ou_ARQ` / `--brute-passwords ARQ_ou_lista` | brute-force de login (CWE-307); ambos aceitam lista separada por vírgula ou arquivo-wordlist, pra usuário e senha |
| `--enum-users ARQ_ou_lista` | enumeração de usuário/e-mail no login (CWE-204), sem precisar acertar senha |
| `--login-url URL` / `--login-user-field` / `--login-pass-field` / `--login-method` | aponta o endpoint de login na mão, pra `--brute-login`/`--enum-users` funcionarem em qualquer API, sem `--openapi` |
| `--authed-urls URL[,...]` | sem `--openapi`: URLs autenticadas a buscar com o token obtido no login, em busca de dado sensível/flag |
| `--brute-otp EMAIL` / `--otp-digits N` / `--new-password` | reset de senha via OTP fraco (CWE-307/640); requer `--openapi` e, pra confirmar o reset de verdade, `--confirm-reset` |
| `--confirm-reset` | autoriza o `--brute-otp` a confirmar o reset de senha de verdade (sem essa flag, só dispara o envio do OTP) |
| `--intel` | com alvo: roda o scan normal e, ao final, mostra **só as CVEs do catálogo KEV (CISA) que de fato bateram** no alvo — `VULNERAVEL (confirmado)` quando um template local da CVE exata disparou, `POSSIVEL` quando a tecnologia detectada bate com o produto da CVE mas o geas não tem teste pra confirmar. Sem alvo, lista o catálogo inteiro |
| `--intel-all` | com `--intel` e alvo, também lista o catálogo KEV inteiro (não só o confirmado/possível) |
| `--intel-file JSON` | usa um catálogo KEV local (para uso offline ou se o acesso à CISA estiver bloqueado) |
| `--intel-days N` | janela do `--intel` em dias (padrão 365) |
| `--no-anim` | não toca a animação do emblema (asas batendo e piscando) na abertura; ela só roda em terminal (TTY) |
| `--xss-only` | só spider + módulo XSS |
| `--list-templates` | lista os templates e sai |
| `--no-dirs` / `--no-xss` / `--no-templates` / `--no-params` / `--no-crawl` | desliga etapas |
| `--full` | spider mais fundo e mais páginas |
| `--insecure, -k` | ignora erro de certificado TLS |
| `-H, --header` / `--cookie` / `-A` | headers / cookie / User-Agent |
| `--proxy` | proxy (ex: Burp `http://127.0.0.1:8080`) |
| `--depth` / `--max-pages` / `-t` / `--timeout` / `--delay` | ajustes do spider/brute |

## Observações

- A detecção de XSS/injeção é **ativa**: dispara payloads nos parâmetros. Rode só em alvos autorizados.
- A base de templates é um ponto de partida — a ideia é você ir **alimentando** com CVEs e checagens novas.
- Para brute sério, use uma wordlist do **SecLists** com `-w`.
