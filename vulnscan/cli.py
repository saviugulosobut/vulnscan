"""
cli.py — ponto de entrada: `vulnscan web <url>` ou `vulnscan android <app.apk>`
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="vulnscan",
        description="Scanner de vulnerabilidades para testar SEUS PRÓPRIOS apps (web e Android).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    web_p = sub.add_parser("web", help="Analisa um site/app web (URL)")
    web_p.add_argument("url", help="URL do app, ex: https://meuapp.com")
    web_p.add_argument("--json", metavar="ARQUIVO", help="Salva o relatório em JSON")

    android_p = sub.add_parser("android", help="Analisa um APK Android")
    android_p.add_argument("apk", help="Caminho para o arquivo .apk")
    android_p.add_argument("--json", metavar="ARQUIVO", help="Salva o relatório em JSON")

    args = parser.parse_args()

    if args.command == "web":
        from .web_scanner import scan_web
        report = scan_web(args.url)
    else:
        from .android_scanner import scan_apk
        report = scan_apk(args.apk)

    report.print_report()

    if getattr(args, "json", None):
        data = {"target": report.target, "findings": [asdict(f) for f in report.findings]}
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        print(f"Relatório salvo em {args.json}")

    # código de saída != 0 se houver achados high, útil para CI
    if any(f.severity == "high" for f in report.findings):
        sys.exit(1)


if __name__ == "__main__":
    main()
