"""
android_scanner.py — análise estática de segurança para arquivos .apk.

Uso previsto: testar o APK do SEU PRÓPRIO app antes de publicar.
Não executa o app, não se conecta a servidores do app — apenas lê o
manifesto, permissões e strings do pacote já compilado.

Requer a lib 'androguard' (ver requirements.txt).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS": "Lê SMS do usuário.",
    "android.permission.SEND_SMS": "Envia SMS (pode gerar custos/abuso).",
    "android.permission.READ_CONTACTS": "Lê contatos do usuário.",
    "android.permission.ACCESS_FINE_LOCATION": "Localização precisa.",
    "android.permission.RECORD_AUDIO": "Grava áudio do microfone.",
    "android.permission.CAMERA": "Acessa a câmera.",
    "android.permission.READ_CALL_LOG": "Lê histórico de chamadas.",
    "android.permission.WRITE_EXTERNAL_STORAGE": "Escreve no armazenamento compartilhado.",
    "android.permission.SYSTEM_ALERT_WINDOW": "Desenha por cima de outros apps (overlay).",
    "android.permission.REQUEST_INSTALL_PACKAGES": "Pode instalar outros APKs.",
}

SECRET_PATTERNS = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "Google API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "Firebase URL": re.compile(r"https://[a-z0-9-]+\.firebaseio\.com"),
    "Chave privada RSA/PEM": re.compile(r"-----BEGIN (RSA )?PRIVATE KEY-----"),
    "Possível senha hardcoded": re.compile(r"(?i)(password|senha|passwd)\s*=\s*['\"][^'\"]{4,}['\"]"),
    "Possível token/secret hardcoded": re.compile(r"(?i)(secret|api_?key|token)\s*=\s*['\"][A-Za-z0-9_\-]{12,}['\"]"),
}


@dataclass
class Finding:
    severity: str
    title: str
    detail: str


@dataclass
class AndroidReport:
    target: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity: str, title: str, detail: str) -> None:
        self.findings.append(Finding(severity, title, detail))

    def print_report(self) -> None:
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        print(f"\n=== Relatório de segurança Android: {self.target} ===\n")
        if not self.findings:
            print("Nenhum achado.")
            return
        for f in sorted(self.findings, key=lambda x: order.get(x.severity, 9)):
            print(f"[{f.severity.upper():6}] {f.title}\n        {f.detail}\n")


def scan_apk(apk_path: str) -> AndroidReport:
    try:
        from androguard.core.apk import APK
    except ImportError as e:
        raise SystemExit(
            "A lib 'androguard' não está instalada. Rode: pip install -r requirements.txt"
        ) from e

    report = AndroidReport(target=apk_path)
    apk = APK(apk_path)

    # --- flags perigosas no manifesto ---
    if apk.get_attribute_value("application", "debuggable") == "true":
        report.add("high", "App marcado como debuggable",
                    "android:debuggable=\"true\" permite anexar um depurador em produção e inspecionar/alterar o app em runtime. Remova antes de publicar.")

    if apk.get_attribute_value("application", "allowBackup") in (None, "true"):
        report.add("medium", "allowBackup habilitado (ou não definido)",
                    "Com ADB, dados do app podem ser extraídos via backup. Defina android:allowBackup=\"false\" se não for necessário.")

    if apk.get_attribute_value("application", "usesCleartextTraffic") == "true":
        report.add("medium", "Tráfego HTTP em texto claro permitido",
                    "usesCleartextTraffic=\"true\" permite conexões HTTP não criptografadas. Prefira HTTPS/TLS sempre.")

    min_sdk = apk.get_min_sdk_version()
    if min_sdk and int(min_sdk) < 23:
        report.add("low", f"minSdkVersion baixo ({min_sdk})",
                    "Versões de Android muito antigas (<6.0) têm menos proteções de segurança do sistema.")

    # --- permissões perigosas ---
    for perm in apk.get_permissions():
        if perm in DANGEROUS_PERMISSIONS:
            report.add("info", f"Permissão sensível: {perm}", DANGEROUS_PERMISSIONS[perm])

    # --- componentes exportados sem proteção ---
    for comp_type, getter in (
        ("activity", apk.get_activities),
        ("service", apk.get_services),
        ("receiver", apk.get_receivers),
        ("provider", apk.get_providers),
    ):
        for name in getter():
            exported = apk.get_attribute_value(comp_type, "exported", name=name)
            permission = apk.get_attribute_value(comp_type, "permission", name=name)
            has_intent_filter = bool(apk.get_intent_filters(comp_type, name))
            is_exported = exported == "true" or (exported is None and has_intent_filter)
            if is_exported and not permission:
                report.add("medium", f"{comp_type.capitalize()} exportado sem permissão: {name}",
                            "Outros apps no dispositivo podem iniciar/usar esse componente diretamente. Restrinja com android:permission ou exported=\"false\" se não precisa ser público.")

    # --- segredos hardcoded nas strings do pacote ---
    try:
        raw_strings = set()
        for f in apk.get_files():
            if f.endswith((".xml", ".json", ".txt")) or "classes" in f:
                try:
                    content = apk.get_file(f).decode("utf-8", errors="ignore")
                except Exception:
                    continue
                raw_strings.add(content)
        blob = "\n".join(raw_strings)
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(blob):
                report.add("high", f"Possível segredo exposto: {label}",
                            "Encontrado um padrão compatível em arquivos do pacote. Segredos não devem ser embutidos no app — use um backend para guardá-los.")
    except Exception:
        pass  # extração de strings é best-effort

    return report
