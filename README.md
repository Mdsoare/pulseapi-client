# ⚡ PulseAPI Client

[![DevSecOps CI/CD Pipeline](https://github.com/Mdsoare/pulseapi-client/actions/workflows/ci-devsecops.yml/badge.svg)](https://github.com/Mdsoare/pulseapi-client/actions/workflows/ci-devsecops.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey.svg)
![Vault](https://img.shields.io/badge/vault-AES--256--GCM-0ea5e9.svg)
![License MIT](https://img.shields.io/badge/license-MIT-green.svg)
![Compliance](https://img.shields.io/badge/compliance-Security%20%26%20Privacy%20by%20Design-purple.svg)

---

🚀 **Cliente REST Nativo, Leve e Seguro com Cofre Criptografado e Pipeline DevSecOps**

O **PulseAPI** é uma ferramenta multiplataforma (**Windows e Linux**) projetada para testes de APIs e endpoints HTTP/HTTPS com **zero telemetria**, **zero dependências externas em tempo de execução** para o motor principal e uma interface gráfica moderna (*Slate/Aurora Dark UI*).

Construído sob os princípios de **Security & Privacy by Design**, o projeto combina uma interface **CLI** (`pulse-cli`) para automação/CI e uma **GUI** (`pulse-gui`) para inspeção interativa, integrando guardrails nativos contra **SSRF**, **CRLF Injection**, exaustão de memória (DoS) e armazenamento seguro de coleções em cofre local **AES-256-GCM**.

---

## 🛠️ Tecnologias Utilizadas

* **Python 3.10+** (biblioteca padrão `urllib`, `ssl`, `ipaddress`, `socket`, `tkinter`)
* **Cryptography** (extra opcional `crypto` para o cofre local `AES-256-GCM` + `PBKDF2-HMAC-SHA256`)
* **Pytest & Pytest-Cov** (suíte automatizada de testes positivos e negativos)
* **Bandit** (SAST — análise estática de segurança)
* **pip-audit** (SCA — auditoria de vulnerabilidades em dependências)
* **PyInstaller** (empacotamento de binários nativos `.exe` e ELF para Linux)
* **GitHub Actions & Dependabot** (CI/CD, governança e releases automatizados)

---

## 📌 Índice

1. [Componentes do Projeto](#-componentes-do-projeto)
2. [Estrutura do Repositório](#-estrutura-do-repositório)
3. [Instalação e Pré-requisitos](#-instalação-e-pré-requisitos)
4. [Guia de Operação](#-guia-de-operação)
   * [Modo 1: Interface Gráfica Moderna (`pulse-gui`)](#modo-1-interface-gráfica-moderna-pulse-gui)
   * [Modo 2: Linha de Comando (`pulse-cli`)](#modo-2-linha-de-comando-pulse-cli)
   * [Gerenciamento do Cofre Criptografado (`vault`)](#gerenciamento-do-cofre-criptografado-vault)
   * [Matriz Completa de Flags e Parâmetros](#matriz-completa-de-flags-e-parâmetros)
5. [Controles de Segurança](#️-controles-de-segurança)
   * [Política Anti-SSRF e Allowlists](#política-anti-ssrf-e-allowlists)
   * [Proteção contra CRLF Injection e DoS](#proteção-contra-crlf-injection-e-dos)
   * [Cofre Local Criptografado (`.pulse.enc`)](#cofre-local-criptografado-pulseenc)
   * [Overview de Cabeçalhos de Segurança](#overview-de-cabeçalhos-de-segurança)
6. [Testes Automatizados (`pytest`)](#-testes-automatizados-pytest)
7. [Pipeline DevSecOps e Releases Nativos](#-pipeline-devsecops-e-releases-nativos)
8. [Licença](#-licença)

---

## 🧩 Componentes do Projeto

| Arquivo / Módulo | Função / Propósito |
| :--- | :--- |
| **`src/pulseapi/security.py`** | Guardrails de validação: allowlist de métodos/esquemas, anti-SSRF, sanitização anti-CRLF e timeout rígido. |
| **`src/pulseapi/client.py`** | Motor HTTP/HTTPS nativo com medição de latência, teto de resposta (5 MiB), validação TLS e overview de cabeçalhos de segurança. |
| **`src/pulseapi/vault.py`** | Cofre local criptografado (`.pulse.enc`) usando `AES-256-GCM` autenticado e derivação `PBKDF2-HMAC-SHA256` (480.000 iterações). |
| **`src/pulseapi/cli.py`** | Interface de linha de comando (`pulse-cli`) para testes rápidos, integração em scripts e manipulação do cofre. |
| **`src/pulseapi/gui.py`** | Interface gráfica multiplataforma (`pulse-gui`) com tema escuro *Slate/Aurora* e integração direta com o cofre. |
| **`tests/test_security.py`** | Testes automatizados positivos e negativos dos guardrails de segurança. |
| **`tests/test_vault.py`** | Testes automatizados de round-trip, senha incorreta e senha curta do cofre. |
| **`.github/workflows/ci-devsecops.yml`** | Pipeline completa com `pytest`, **Bandit** (SAST), **pip-audit** (SCA), build **PyInstaller** e publicação de `SHA256SUMS`. |

---

## 📂 Estrutura do Repositório

```text
pulseapi-client/
├── .github/
│   ├── workflows/
│   │   └── ci-devsecops.yml         # CI/CD: Testes, SAST, SCA, PyInstaller & Release
│   ├── dependabot.yml               # Atualizações semanais (pip e github-actions)
│   └── pull_request_template.md     # Checklist de segurança para Pull Requests
├── src/
│   └── pulseapi/
│       ├── __init__.py
│       ├── cli.py                   # Entrypoint CLI (pulse-cli)
│       ├── client.py                # Motor HTTP/HTTPS e análise de cabeçalhos
│       ├── gui.py                   # Entrypoint GUI moderna (pulse-gui)
│       ├── security.py              # Guardrails anti-SSRF, anti-CRLF e limites
│       └── vault.py                 # Cofre local AES-256-GCM
├── tests/
│   ├── test_security.py             # Testes positivos/negativos de segurança
│   └── test_vault.py                # Testes do cofre criptografado
├── pyproject.toml                   # Metadados, extras e entrypoints
├── SECURITY.md                      # Política de segurança e divulgação
└── README.md                        # Documentação oficial
```

---

## 🚀 Instalação e Pré-requisitos

### Pré-requisitos

* **Sistemas Operacionais:** Windows 10/11 ou Linux (Debian, Ubuntu, RHEL, Fedora, Arch, etc.).
* **Python:** versão `3.10` ou superior.
* **Tkinter:** necessário apenas para executar a interface gráfica (`pulse-gui`). Em distribuições Debian/Ubuntu: `sudo apt install python3-tk`.

### Instalação a partir do Código-Fonte

```bash
# 1. Clonar o repositório
git clone https://github.com/Mdsoare/pulseapi-client.git
cd pulseapi-client

# 2. Criar e ativar o ambiente virtual
python -m venv .venv
source .venv/bin/activate      # Linux/macOS
# .venv\Scripts\activate       # Windows (PowerShell/CMD)

# 3. Instalar com suporte ao cofre e ferramentas de desenvolvimento
pip install -e ".[dev]"
```

*(Para instalar apenas o suporte ao cofre criptografado, utilize `pip install -e ".[crypto]"`.)*

---

## 💻 Guia de Operação

### Modo 1: Interface Gráfica Moderna (`pulse-gui`)

Inicie a interface desktop *Slate/Aurora*:

```bash
pulse-gui
```

Recursos disponíveis na GUI:

* Seleção de método HTTP (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, `TRACE`).
* Campo de URL com validação de segurança imediata.
* Checkbox explícito para **Permitir redes privadas / localhost** (relaxa o anti-SSRF apenas sob demanda).
* Botões **Salvar no Cofre** e **Abrir Cofre** para gerenciar arquivos `.pulse.enc`.
* Painel de resposta exibindo código de status, latência em `ms`, tamanho em bytes, **overview de cabeçalhos de segurança** e corpo formatado (JSON automático).

---

### Modo 2: Linha de Comando (`pulse-cli`)

Ideal para testes rápidos, diagnósticos de servidores e automação em pipelines:

```bash
# 1. Requisição GET simples com overview de cabeçalhos de segurança
pulse-cli GET https://httpbin.org/get

# 2. Requisição POST com cabeçalho customizado e payload JSON
pulse-cli POST https://httpbin.org/post \
  -H "Content-Type: application/json" \
  -d '{"projeto": "PulseAPI"}'

# 3. Saída estruturada em JSON com timeout customizado
pulse-cli GET https://httpbin.org/headers -t 15 --json

# 4. Teste explícito em ambiente local (opt-in para relaxar anti-SSRF)
pulse-cli GET http://127.0.0.1:8000/health --allow-private
```

---

### Gerenciamento do Cofre Criptografado (`vault`)

```bash
# Salvar uma requisição em um novo cofre (a senha será solicitada de forma oculta)
pulse-cli vault save minhas-apis.pulse.enc "Healthcheck" GET https://httpbin.org/get

# Adicionar mais uma requisição a um cofre existente (--append)
pulse-cli vault save minhas-apis.pulse.enc "Criar Item" POST https://httpbin.org/post \
  -H "Content-Type: application/json" \
  -d '{"status": "ativo"}' \
  --append

# Listar todas as requisições salvas no cofre
pulse-cli vault list minhas-apis.pulse.enc
```

---

### Matriz Completa de Flags e Parâmetros

| Flag | Argumento | Padrão | Descrição |
| :--- | :--- | :--- | :--- |
| `method` | `<MÉTODO>` | *Obrigatório* | `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, `TRACE`. |
| `url` | `<URL>` | *Obrigatório* | URL alvo com esquema `http://` ou `https://`. |
| `-H, --header` | `'Chave: Valor'` | *Nenhum* | Adiciona cabeçalho HTTP customizado (pode ser repetido). |
| `-d, --data` | `<PAYLOAD>` | *Nenhum* | Corpo da requisição (string ou JSON). |
| `-t, --timeout` | `<SEGUNDOS>` | `10.0` | Timeout máximo da requisição (limite rígido de `60s`). |
| `--allow-private` | *Nenhum* | `false` | Permite IPs privados/loopback (opt-in explícito contra o bloqueio anti-SSRF). |
| `--json` | *Nenhum* | `false` | Exibe o resultado completo em formato JSON estruturado. |
| `-h, --help` | *Nenhum* | - | Exibe a ajuda rápida do comando. |

---

## 🛡️ Controles de Segurança

### Política Anti-SSRF e Allowlists

* **Allowlist de métodos e esquemas:** rejeita automaticamente métodos desconhecidos e esquemas perigosos (como `file://`, `ftp://`, `gopher://`).
* **Bloqueio de redes internas por padrão:** resolve o hostname e bloqueia conexões para endereços privados (`RFC 1918`), *loopback* (`127.0.0.1`, `::1`), *link-local* (incluindo metadados de nuvem `169.254.169.254`), *multicast* e reservados, a menos que o usuário habilite `--allow-private`.

### Proteção contra CRLF Injection e DoS

* **Sanitização anti-CRLF:** rejeita URLs e cabeçalhos contendo `\r`, `\n` ou byte nulo (`\x00`).
* **Timeout rígido:** qualquer valor menor/igual a `0` ou maior que `60` segundos é bloqueado.
* **Teto de resposta (5 MiB):** impede exaustão de memória caso o servidor remoto retorne payloads massivos.
* **TLS verificado por padrão:** utiliza `ssl.create_default_context()` em todas as conexões HTTPS.
* **Zero telemetria:** `User-Agent` neutro (`PulseAPI/3.0`) e nenhum envio de dados para terceiros.

### Cofre Local Criptografado (`.pulse.enc`)

* **Criptografia autenticada:** `AES-256-GCM` com validação de integridade (`InvalidTag`) contra adulteração de arquivo ou senha incorreta.
* **Derivação forte de chave:** `PBKDF2-HMAC-SHA256` com **480.000 iterações**, `salt` de 16 bytes e `nonce` de 12 bytes gerados aleatoriamente via CSPRNG (`os.urandom`).
* **Hardening em disco:** permissão `0600` aplicada automaticamente ao arquivo gerado em sistemas POSIX (Linux/macOS).

### Overview de Cabeçalhos de Segurança

Toda resposta apresenta um resumo imediato dos principais cabeçalhos defensivos:

* `Strict-Transport-Security` (HSTS)
* `Content-Security-Policy` (CSP)
* `X-Content-Type-Options`
* `X-Frame-Options`
* `Referrer-Policy`
* `Permissions-Policy`
* `Cache-Control`
* `Server`

---

## 🧪 Testes Automatizados (`pytest`)

Execute a suíte de testes positivos e negativos (validação de métodos, timeouts, CRLF, esquemas, anti-SSRF e round-trip/falha de senha do cofre):

```bash
# Executar testes com relatório de cobertura
pytest --cov=pulseapi

# Executar análise estática de segurança (SAST)
bandit -r src/pulseapi -ll

# Executar auditoria de dependências (SCA)
pip-audit
```

---

## 📦 Pipeline DevSecOps e Releases Nativos

A pipeline definida em `.github/workflows/ci-devsecops.yml` executa automaticamente a cada push, Pull Request ou tag de versão:

1. **Testes & SAST:** matriz `ubuntu-latest` e `windows-latest` (Python `3.11` e `3.12`) rodando `pytest` e **Bandit**.
2. **SCA:** varredura de dependências com **pip-audit**.
3. **Build Nativo & Release (`tags v*`):** gera os executáveis `pulse-cli-linux`, `pulse-gui-linux`, `pulse-cli-windows.exe` e `pulse-gui-windows.exe` via **PyInstaller**, acompanhados dos manifestos de integridade `SHA256SUMS`.

---

## 📜 Licença

Este projeto está sob a licença [MIT](LICENSE).

---

*Desenvolvido por **Marcelo Soares** | Especialista em Segurança da Informação e Computação Forense.*
