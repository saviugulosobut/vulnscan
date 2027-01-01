"""
web_scanner.py — verificações de segurança não-destrutivas para aplicações web.

Uso previsto: testar SEU PRÓPRIO site/aplicação, com autorização.
Todas as checagens aqui são passivas ou usam sondas inofensivas (sem
explorar nada, sem enviar payloads destrutivos). O objetivo é apontar
configurações fracas comuns, não comprometer o alvo.
"""

from __future__ import annotations

import socket
import ssl
import uuid
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

import requests

requests.packages.urllib3.disable_warnings()  # para permitir checar certs inválidos sem barulho

TIMEOUT = 8

SECURITY_HEADERS = {
    "content-security-policy": "Ajuda a mitigar XSS/injeção de conteúdo.",
    "x-frame-options": "Previne clickjacking.",
    "x-content-type-options": "Previne MIME sniffing.",
    "strict-transport-security": "Força HTTPS (HSTS).",
    "referrer-policy": "Controla vazamento de URLs via Referer.",
    "permissions-policy": "Restringe APIs do navegador (câmera, geo, etc).",
}

COMMON_SENSITIVE_PATHS = [
    ".git/config",
    ".git/HEAD",
    ".env",
    ".env.local",
    "wp-config.php.bak",
    "config.php.bak",
    "backup.zip",
    "backup.sql",
    ".DS_Store",
    "admin/",
    ".well-known/security.txt",
]


@dataclass
class Finding:
    severity: str  # info | low | medium | high
    title: str
    detail: str


@dataclass
class WebReport:
    target: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity: str, title: str, detail: str) -> None:
        self.findings.append(Finding(severity, title, detail))

    def print_report(self) -> None:
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        print(f"\n=== Relatório de segurança web: {self.target} ===\n")
        if not self.findings:
            print("Nenhum achado.")
            return
        for f in sorted(self.findings, key=lambda x: order.get(x.severity, 9)):
            print(f"[{f.severity.upper():6}] {f.title}\n        {f.detail}\n")


def _get(url: str, **kwargs) -> requests.Response | None:
    try:
        return requests.get(url, timeout=TIMEOUT, verify=True, allow_redirects=True, **kwargs)
    except requests.exceptions.SSLError:
        try:
            return requests.get(url, timeout=TIMEOUT, verify=False, allow_redirects=True, **kwargs)
        except requests.RequestException:
            return None
    except requests.RequestException:
        return None


def check_headers(base_url: str, report: WebReport) -> requests.Response | None:
    resp = _get(base_url)
    if resp is None:
        report.add("high", "Site inacessível", f"Não foi possível conectar em {base_url}.")
        return None

    headers_lower = {k.lower(): v for k, v in resp.headers.items()}

    for header, why in SECURITY_HEADERS.items():
        if header not in headers_lower:
            report.add("medium", f"Header ausente: {header}", why)

    server = headers_lower.get("server")
    if server:
        report.add("low", "Versão de servidor exposta", f"Header Server revela: '{server}'. Considere ocultar a versão.")

    x_powered = headers_lower.get("x-powered-by")
    if x_powered:
        report.add("low", "Tecnologia exposta (X-Powered-By)", f"'{x_powered}' — pode ajudar um atacante a mirar exploits conhecidos.")

    for cookie in resp.cookies:
        flags = []
        if not cookie.secure:
            flags.append("Secure")
        if not cookie.has_nonstandard_attr("HttpOnly") and "httponly" not in str(cookie._rest).lower():
            flags.append("HttpOnly")
        if flags:
            report.add("medium", f"Cookie '{cookie.name}' sem flag(s) {', '.join(flags)}",
                        "Cookies de sessão sem Secure/HttpOnly podem ser roubados via XSS ou rede insegura.")

    return resp


def check_https_redirect(base_url: str, report: WebReport) -> None:
    parsed = urlparse(base_url)
    if parsed.scheme != "https":
        return
    http_url = urlunparse(parsed._replace(scheme="http"))
    try:
        resp = requests.get(http_url, timeout=TIMEOUT, allow_redirects=False)
        if resp.status_code not in (301, 302, 307, 308) or "https" not in resp.headers.get("Location", ""):
            report.add("medium", "HTTP não redireciona para HTTPS",
                        f"{http_url} não força HTTPS automaticamente.")
    except requests.RequestException:
        pass  # porta 80 pode nem estar aberta, sem problema


def check_tls_cert(base_url: str, report: WebReport) -> None:
    parsed = urlparse(base_url)
    if parsed.scheme != "https":
        return
    host = parsed.hostname
    port = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                ssock.getpeercert()
    except ssl.SSLCertVerificationError as e:
        report.add("high", "Certificado TLS inválido", str(e))
    except Exception:
        pass


def check_sensitive_paths(base_url: str, report: WebReport) -> None:
    for path in COMMON_SENSITIVE_PATHS:
        url = urljoin(base_url.rstrip("/") + "/", path)
        resp = _get(url)
        if resp is not None and resp.status_code == 200 and len(resp.content) > 0:
            report.add("high", f"Caminho sensível acessível: /{path}",
                        f"Status {resp.status_code} em {url}. Pode vazar configs, segredos ou histórico git.")


def check_reflected_xss(base_url: str, report: WebReport) -> None:
    """Sonda INOFENSIVA: injeta um marcador único em cada parâmetro de query
    e verifica se ele volta sem escape no HTML. Não executa nada no navegador."""
    parsed = urlparse(base_url)
    qs = parse_qs(parsed.query)
    if not qs:
        return
    marker = f"vs{uuid.uuid4().hex[:8]}"
    for param in qs:
        new_qs = {k: (marker if k == param else v[0]) for k, v in qs.items()}
        test_url = urlunparse(parsed._replace(query=urlencode(new_qs)))
        resp = _get(test_url)
        if resp is not None and marker in resp.text:
            report.add("high", f"Possível XSS refletido no parâmetro '{param}'",
                        f"O valor enviado em '{param}' voltou sem escape na resposta de {test_url}. Valide/escape entradas do usuário.")


def check_sql_error_based(base_url: str, report: WebReport) -> None:
    """Sonda INOFENSIVA: adiciona uma aspa simples a cada parâmetro e procura
    por mensagens de erro de banco de dados na resposta (detecção passiva,
    não tenta extrair dados)."""
    parsed = urlparse(base_url)
    qs = parse_qs(parsed.query)
    if not qs:
        return
    error_signatures = [
        "sql syntax", "mysql_fetch", "ORA-01756", "SQLSTATE",
        "unclosed quotation mark", "pg_query()", "sqlite3.OperationalError",
    ]
    for param in qs:
        new_qs = {k: ((v[0] + "'") if k == param else v[0]) for k, v in qs.items()}
        test_url = urlunparse(parsed._replace(query=urlencode(new_qs)))
        resp = _get(test_url)
        if resp is None:
            continue
        lowered = resp.text.lower()
        for sig in error_signatures:
            if sig.lower() in lowered:
                report.add("high", f"Possível SQL Injection no parâmetro '{param}'",
                            f"Mensagem de erro de banco ('{sig}') apareceu ao enviar aspa em '{param}'. Use queries parametrizadas.")
                break


def check_directory_listing(base_url: str, report: WebReport) -> None:
    for path in ("uploads/", "files/", "static/", "assets/", "backup/"):
        url = urljoin(base_url.rstrip("/") + "/", path)
        resp = _get(url)
        if resp is not None and resp.status_code == 200 and "Index of /" in resp.text:
            report.add("medium", f"Listagem de diretório ativa: /{path}",
                        f"{url} expõe a listagem de arquivos do diretório.")


def scan_web(target: str) -> WebReport:
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    report = WebReport(target=target)
    check_headers(target, report)
    check_https_redirect(target, report)
    check_tls_cert(target, report)
    check_sensitive_paths(target, report)
    check_directory_listing(target, report)
    check_reflected_xss(target, report)
    check_sql_error_based(target, report)
    return report
