# API Receptiva do Fornecedor Externo — Guia de Instalação Local

Este documento apresenta o passo a passo completo para clonar, configurar e executar localmente o repositório **[DaviLNogueira/servicenow-receptive-supplier-api](https://github.com/DaviLNogueira/servicenow-receptive-supplier-api)**, desenvolvido em **Python** com **FastAPI** para integração receptiva com a plataforma **ServiceNow**.

---

## 1. Pré-requisitos

Certifique-se de ter as seguintes ferramentas instaladas em sua máquina antes de iniciar:

* **Python 3.12+** (compatível com Python 3.10 ou superior)
* **Git**
* **OpenSSL** (utilizado para gerar chaves RSA e certificados locais para testes)

---

## 2. Clonagem e Configuração do Ambiente

### 2.1. Clonar o repositório
```bash
git clone https://github.com/DaviLNogueira/servicenow-receptive-supplier-api.git
cd servicenow-receptive-supplier-api
```

### 2.2. Criar e ativar o ambiente virtual (`.venv`)

**No Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

**No Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 2.3. Instalar as dependências
Com o ambiente virtual ativado, atualize o `pip` e instale os pacotes listados em `requirements.txt`:
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 3. Geração de Chaves RSA (`.pem`) para Testes Locais

A API valida as *assertions* JWT enviadas pelo ServiceNow utilizando criptografia assimétrica (**RS256**). Para simular esse fluxo localmente, gere um par de chaves RSA (`private.pem` e `public.pem`) na raiz do projeto:

```bash
# 1. Gera a chave privada (utilizada para assinar tokens JWT de teste)
openssl genrsa -out private.pem 2048

# 2. Extrai a chave pública correspondente (configurada na API para validar a assinatura)
openssl rsa -in private.pem -pubout -out public.pem
```

> **Importante:** Nunca faça commit do arquivo `private.pem` no GitHub (ele já está bloqueado no `.gitignore`).

---

## 4. Configuração das Variáveis de Ambiente (`.env`)

### 4.1. Criar o arquivo `.env`
Copie o arquivo de exemplo para criar a sua configuração local:
```bash
cp .env.example .env
```

### 4.2. Gerar os valores necessários

1. **Gerar uma chave secreta forte para `JWT_SECRET_KEY` (64 caracteres):**
   ```bash
   openssl rand -hex 32
   ```

2. **Converter a chave pública (`public.pem`) para linha única com `\n`:**
   ```bash
   awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' public.pem
   ```

### 4.3. Preencher o arquivo `.env`
Abra o arquivo `.env` e preencha com os valores gerados:

```env
# Credenciais OAuth2 esperadas no corpo x-www-form-urlencoded do endpoint /api/v1/oauth/token
EXPECTED_CLIENT_ID=servicenow_client_id
EXPECTED_CLIENT_SECRET=123

# Chave secreta simétrica HMAC (HS256) para assinar os Access Tokens emitidos pela API
# ATENÇÃO: Não deixe este campo vazio ou apenas com espaços em branco!
JWT_SECRET_KEY=8f4b2e9a1c7d6035e8a94b2f107d3c6e9a5b8214f70c3d9e6a1b4827c5f09e31
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=60

# Chave pública RSA (PEM) utilizada para validar o JWT assinado pelo ServiceNow
SERVICENOW_PUBLIC_KEY_RAW="-----BEGIN PUBLIC KEY-----\nCOLE_AQUI_O_CONTEUDO_DO_PUBLIC_PEM\n-----END PUBLIC KEY-----"
```

---

## 5. Executando a Aplicação

Inicie o servidor local com **Uvicorn** na porta `8181`:

```bash
uvicorn app.main:app --reload --port 8181
```

Após a inicialização (`Application startup complete`), acesse:

* **URL Base da API:** `http://127.0.0.1:8181`
* **Swagger UI (Documentação Interativa):** `http://127.0.0.1:8181/docs`
* **ReDoc:** `http://127.0.0.1:8181/redoc`

---

## 6. Validação Rápida da Instalação

Com o servidor rodando em um terminal, abra outro terminal (com o `.venv` ativo) e execute os comandos abaixo para testar a autenticação e o envio de um chamado:

### 6.1. Gerar um token JWT de teste (`assertion`) e obter o `access_token`
```bash
ASSERTION=$(python3 -c '
import jwt, uuid
from datetime import datetime, timedelta, timezone

with open("private.pem", "rb") as f:
    private_key = f.read()

now = datetime.now(timezone.utc)
payload = {
    "sub": "servicenow_client_id",
    "iat": int(now.timestamp()),
    "exp": int((now + timedelta(minutes=10)).timestamp()),
    "jti": str(uuid.uuid4())
}
print(jwt.encode(payload, private_key, algorithm="RS256"))
')

curl -X POST "http://127.0.0.1:8181/api/v1/oauth/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer" \
  -d "client_id=servicenow_client_id" \
  -d "client_secret=123" \
  -d "assertion=$ASSERTION"
```

### 6.2. Consultar logs em memória
```bash
curl -X GET "http://127.0.0.1:8181/api/v1/logs"
```

---

## 7. Estrutura Básica do Repositório

```text
servicenow-receptive-supplier-api/
├── app/
│   ├── __init__.py       # Inicializador do pacote
│   ├── config.py         # Leitura e validação das variáveis de ambiente (.env)
│   ├── security.py       # Validação de credenciais OAuth2 e assinatura/verificação JWT
│   └── main.py           # Rotas FastAPI, middleware de logs e modelos Pydantic
├── .env.example          # Modelo de configuração de ambiente
├── .gitignore            # Arquivos ignorados pelo Git
├── requirements.txt      # Dependências Python
└── vercel.json           # Configuração de deploy na Vercel
```