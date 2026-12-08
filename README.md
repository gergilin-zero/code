# geas

Scanner web **por templates** para CTF e pentest autorizado — o melhor do **nikto** + **nuclei** num só lugar, em Python puro (stdlib), rodando igual em **Linux e Windows**.

Em uma passada ele:

- faz **spider** no alvo e acha URLs, parâmetros e formulários;
- roda uma **engine de templates JSON** (igual nuclei) que mostra **a parte vulnerável e sobre o quê** — XSS, SQLi, LFI, RCE, SSTI, open redirect, CVEs, arquivos expostos, misconfig — com severidade, tipo, CVE e referência;
- tem um **módulo de XSS dedicado e inteligente**: detecta o **contexto da reflexão** (HTML, atributo, `<script>`, comentário), vê **quais caracteres passam sem encode** e diz **o payload exato** que quebra o contexto;
- faz **brute de diretórios/arquivos** com wordlist (embutida ou sua);
- faz **fingerprint de tecnologia** e extrai **comentários HTML** (vazam dicas/flags em CTF);
- exporta **relatório em JSON** e sugere os **próximos comandos** (sqlmap, ffuf, nuclei, nikto, git-dumper).

> ⚠️ Use **somente** contra alvos que você tem autorização para testar (CTF, laboratórios, pentest com escopo).

## Por que templates?

A lógica das checagens mora em `templates/*.json`, **separada do código**. Você alimenta vulns/CVEs novos criando um arquivo JSON — **sem reescrever o `geas.py`**. É o modelo do nuclei, mas em JSON e mais simples.

```
geas.py
templates/
  cve/          # CVEs (Apache 2.4.49, Spring Actuator, ...)
  exposures/    # .git, .env, phpinfo, .DS_Store, ...
  fuzz/         # xss, sqli (erro e time-based), lfi, ssti, cmd injection, open redirect
  misconfig/    # directory listing, headers ausentes, ...
wordlists/
  common.txt    # wordlist de brute (foco CTF)
```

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

Em templates `fuzz`, use **`{{payload}}`** dentro de `words` para casar o próprio payload refletido (XSS). Coloque o arquivo em `templates/` (qualquer subpasta) ou passe uma pasta extra com `-T`.

## Opções principais

| flag | o que faz |
|------|-----------|
| `-o, --output` | salva relatório JSON |
| `-w, --wordlist` | wordlist custom pro brute |
| `-T, --templates` | pasta extra de templates (repetível) |
| `--tags` | só templates com estas tags (csv) |
| `--severity` | só estas severidades (csv) |
| `--xss-only` | só spider + módulo XSS |
| `--list-templates` | lista os templates e sai |
| `--no-dirs` / `--no-xss` / `--no-templates` / `--no-crawl` | desliga etapas |
| `--full` | spider mais fundo e mais páginas |
| `--insecure, -k` | ignora erro de certificado TLS |
| `-H, --header` / `--cookie` / `-A` | headers / cookie / User-Agent |
| `--proxy` | proxy (ex: Burp `http://127.0.0.1:8080`) |
| `--depth` / `--max-pages` / `-t` / `--timeout` / `--delay` | ajustes do spider/brute |

## Observações

- A detecção de XSS/injeção é **ativa**: dispara payloads nos parâmetros. Rode só em alvos autorizados.
- A base de templates é um ponto de partida — a ideia é você ir **alimentando** com CVEs e checagens novas.
- Para brute sério, use uma wordlist do **SecLists** com `-w`.
