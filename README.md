# vulnscan

Scanner de vulnerabilidades simples para testar **seus próprios** apps — web e Android — antes de publicar.

> ⚠️ Use apenas em aplicações que você possui ou tem autorização explícita para testar. Escanear sistemas de terceiros sem permissão pode ser crime.

## O que ele verifica

### Web (`vulnscan web <url>`)
- Headers de segurança ausentes (CSP, HSTS, X-Frame-Options, etc.)
- Cookies sem `Secure`/`HttpOnly`
- Redirecionamento HTTP → HTTPS
- Validade do certificado TLS
- Caminhos sensíveis expostos (`.git/`, `.env`, backups...)
- Listagem de diretório ativa
- Indícios de XSS refletido (sonda inofensiva, sem payload de ataque real)
- Indícios de SQL Injection baseada em erro (sonda inofensiva)

### Android (`vulnscan android <app.apk>`)
- `debuggable="true"` em produção
- `allowBackup` habilitado
- Tráfego HTTP em texto claro (`usesCleartextTraffic`)
- `minSdkVersion` desatualizado
- Permissões sensíveis declaradas
- Componentes (activity/service/receiver/provider) exportados sem proteção
- Segredos (chaves de API, senhas, tokens) deixados no código/recursos do APK

Tudo é **análise estática e sondas não-destrutivas** — nada aqui explora falhas de verdade ou modifica o alvo.

## Instalação

```bash
git clone https://github.com/saviugulosobut/vulnscan.git
cd vulnscan
pip install -r requirements.txt
pip install -e .
```

## Uso

```bash
# Testar um site
vulnscan web https://meuapp.com --json relatorio_web.json

# Testar um APK
vulnscan android ./app-release.apk --json relatorio_android.json
```

O comando termina com código de saída `1` se houver algum achado de severidade **alta**, para facilitar integração em CI.

## Licença

Uso livre para fins de teste e aprendizado nos seus próprios projetos.
