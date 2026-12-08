# ctfscan

Scanner de recon web no estilo **nuclei/nikto**, focado em **CTF** e pentest autorizado.

Em uma passada ele:

- faz **spider** no alvo e acha URLs, parâmetros e formulários;
- identifica **onde dá pra tentar** XSS, SQLi, LFI/RFI, RCE, SSTI, SSRF, IDOR, upload e falhas de auth — classificando cada parâmetro/campo real;
- **confirma reflexão** de parâmetros (injeta um marcador único e vê se volta no HTML → superfície real de XSS/SSTI);
- faz **brute de diretórios e arquivos** (wordlist embutida com foco CTF: `.git`, `.env`, backups, `flag.txt`, painéis admin, etc.);
- faz **fingerprint de tecnologia** (headers, cookies, `<meta generator>`) e sugere **CVEs** conhecidos;
- extrai **comentários HTML** (em CTF costumam vazar dicas/flags);
- aponta **headers de segurança ausentes**;
- sugere os **próximos comandos** (sqlmap, ffuf, nuclei, nikto, git-dumper…) já montados com o alvo.

Roda em **Linux e Windows**, Python 3.7+, **sem dependências externas** (só a stdlib).

> ⚠️ Use **somente** contra alvos que você tem autorização para testar (CTF, laboratórios, pentest com escopo).

## Instalação

Nenhuma. Só precisa do Python 3.

```bash
git clone <este repo>
cd teste
python3 ctfscan.py --help
```

No Windows:

```bash
python ctfscan.py --help
```

## Uso

```bash
# scan padrão (spider depth 2 + classificação + brute de dirs)
python3 ctfscan.py http://10.10.10.10/

# modo completo (spider mais fundo, mais páginas)
python3 ctfscan.py http://alvo:8080/ --full -o relatorio.json

# alvo HTTPS com certificado self-signed (comum em CTF)
python3 ctfscan.py https://alvo/ --insecure

# autenticado (cookie de sessão / header)
python3 ctfscan.py http://alvo/ --cookie 'PHPSESSID=abc123' -H 'Authorization: Bearer xxx'

# passando pelo Burp pra inspecionar o tráfego
python3 ctfscan.py http://alvo/ --proxy http://127.0.0.1:8080

# wordlist própria pro brute de diretórios
python3 ctfscan.py http://alvo/ -w /usr/share/seclists/Discovery/Web-Content/common.txt

# só a URL dada, sem spider e sem brute
python3 ctfscan.py http://alvo/pagina.php --no-crawl --no-dirs
```

## Opções principais

| flag | o que faz |
|------|-----------|
| `-o, --output` | salva relatório em JSON |
| `-w, --wordlist` | wordlist custom pro brute |
| `--depth N` | profundidade do spider (padrão 2) |
| `--max-pages N` | limite de páginas no spider (padrão 150) |
| `-t, --threads N` | threads do brute (padrão 20) |
| `--timeout N` | timeout por request (padrão 10s) |
| `--delay N` | delay entre requests (anti rate-limit) |
| `--full` | modo completo (depth 3, mais páginas) |
| `--no-dirs` | não faz brute de diretórios |
| `--no-reflect` | não testa reflexão de parâmetros |
| `--no-crawl` | não faz spider (só a URL dada) |
| `--insecure, -k` | ignora erro de certificado TLS |
| `-H, --header` | header extra (repetível) |
| `--cookie` | cookie(s) pra requests autenticados |
| `--proxy` | proxy (ex: Burp em `http://127.0.0.1:8080`) |
| `-A, --user-agent` | User-Agent custom |
| `-v, --verbose` | saída verbosa |

## O que cada tipo de vuln significa no relatório

- **SQLI** — o parâmetro provavelmente entra numa query SQL. Teste `'`, `' OR 1=1-- -`, depois `sqlmap`.
- **LFI** — parece alimentar `include()`/`readfile()`. Teste `../../../../etc/passwd`, `php://filter`, wrappers.
- **XSS** — valor refletido no HTML. Confirmado quando aparece `[REFLETIDO]`. Teste `<script>`, `onerror`, etc.
- **SSTI** — pode cair num motor de template. Teste `{{7*7}}` → se virar `49`, é SSTI.
- **RCE** — pode chegar a `system()`/`exec()`. Teste `; id`, `| id`, `$(id)`.
- **SSRF** — aceita URL/host. Teste `http://127.0.0.1`, `http://169.254.169.254/` (metadata), `file://`.
- **IDOR** — identificador direto de objeto. Troque o valor por vizinhos / de outro usuário.
- **UPLOAD** — campo de upload. Teste bypass de extensão/MIME, webshell.
- **AUTH** — campo de login/estado. Credenciais default, SQLi no login, manipular `role`/`is_admin`, JWT.

## Saída JSON

Com `-o out.json` você recebe um objeto com: `technologies`, `cve_hints`, `security_headers_missing`, `interesting` (arquivos sensíveis), `comments`, `injection_points`, `directories` e `forms` — fácil de integrar com outros scripts.

## Observações

- A wordlist embutida é pequena e focada em CTF. Pra brute sério, passe uma do **SecLists** com `-w`.
- A detecção de reflexão é passiva/segura: injeta só um marcador alfanumérico, não dispara payloads de verdade.
- A base de CVEs é curada e serve pra **orientar a pesquisa** — sempre confirme a versão exata e valide manualmente.
