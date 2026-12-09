from datetime import datetime
from typing import List, Optional, Any
from fastapi import FastAPI, Depends, Form, HTTPException, status
from pydantic import BaseModel, Field

from app.security import (
    validate_servicenow_jwt_assertion,
    create_access_token,
    verify_bearer_access_token
)
from app.config import settings
import logging
import traceback
from fastapi import FastAPI, Request, status ,Path
from fastapi.responses import JSONResponse
from collections import deque
from datetime import datetime, timezone
import json
import jwt
from fastapi import FastAPI, Request
from starlette.middleware.base import BaseHTTPMiddleware
from urllib.parse import parse_qs


# Instância do seu logger
logger = logging.getLogger(__name__)


# 1. Buffer global em memória (armazena os últimos 100 registros)
LOGS_BUFFER = deque(maxlen=100)



class RequestLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        # Ignora chamadas para a própria rota de logs para não poluir o histórico
        if request.url.path == "/api/v1/logs":
            return await call_next(request)

        method = request.method
        url = str(request.url)
        path = request.url.path
        headers = dict(request.headers)

        decoded_token = None

        # 1. Tenta decodificar o JWT do Header Authorization (Bearer token)
        auth_header = request.headers.get("authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]
            try:
                decoded_token = jwt.decode(token, options={"verify_signature": False})
            except Exception as exc:
                decoded_token = f"Erro ao decodificar token do Header: {str(exc)}"

        # 2. Lê o corpo da requisição
        body_bytes = await request.body()
        body_str = body_bytes.decode("utf-8", errors="ignore") if body_bytes else ""
        body = None

        # Tenta interpretar o body como JSON ou Form-Urlencoded
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            try:
                body = json.loads(body_str) if body_str else None
            except Exception:
                body = body_str
        elif "application/x-www-form-urlencoded" in content_type:
            # Parse de parâmetros form-urlencoded (ex: grant_type=...&assertion=...)
            parsed_form = parse_qs(body_str)
            # Converte valores de lista para strings simples para facilidade de leitura
            body = {k: v[0] if len(v) == 1 else v for k, v in parsed_form.items()}
        else:
            body = body_str if body_str else None

        # 3. Se decoded_token ainda for None, busca por 'assertion' no body (ex: OAuth JWT Bearer)
        if not decoded_token and isinstance(body, dict):
            assertion_token = body.get("assertion")
            if assertion_token:
                try:
                    decoded_token = jwt.decode(assertion_token, options={"verify_signature": False})
                except Exception as exc:
                    decoded_token = f"Erro ao decodificar assertion: {str(exc)}"

        # Re-injeta a stream para que o FastAPI continue conseguindo ler Form(...) ou Body(...)
        async def receive():
            return {"type": "http.request", "body": body_bytes}

        request = Request(request.scope, receive=receive)

        # Monta a estrutura do log
        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": method,
            "path": path,
            "url": url,
            "headers": headers,
            "decoded_token": decoded_token,
            "body": body,
        }

        # Adiciona o log no início do buffer (mais recente primeiro)
        LOGS_BUFFER.appendleft(log_entry)

        # Log no stdout
        print(f"[LOGGED REQUEST] {json.dumps(log_entry, default=str, ensure_ascii=False)}")

        return await call_next(request)
app = FastAPI(
    title="API Receptiva do Fornecedor Externo",
    description="Endpoint receptivo para receber chamados e atualizações originados na ferramenta ServiceNow.",
    version="1.0.0"
)

app.add_middleware(RequestLoggingMiddleware)

# Interceptador Global de Erros 500
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    # Imprime a pilha de erros completa no terminal e nos Logs da Vercel
    logger.error(f"Erro na rota {request.method} {request.url.path}: {str(exc)}")
    logger.error(traceback.format_exc())

    # Retorna o erro em formato JSON estruturado em vez do HTML padrão
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "status": 500,
            "error_type": exc.__class__.__name__,
            "message": "Erro interno no servidor.",
            "detail": str(exc),
            "path": request.url.path
        }
    )

# -------------------------------------------------------------------
# Modelos Pydantic para Autenticação
# -------------------------------------------------------------------

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int

# -------------------------------------------------------------------
# Modelos Pydantic (Validação das requisições enviadas pelo ServiceNow)
# -------------------------------------------------------------------

class ServiceNowReceivePayload(BaseModel):
    """
    Modelo Pydantic mapeado exatamente para o JSON de evento/chamado enviado pelo ServiceNow.
    """
    schema_version: str = Field(
        ...,
        description="Versão do schema do payload (ex: 1.0)"
    )
    event_id: str = Field(
        ...,
        description="UUID único identificador do evento"
    )
    event_type: str = Field(
        ...,
        description="Tipo do evento (ex: record.assigned, record.created)"
    )
    source_table: str = Field(
        ...,
        description="Tabela de origem no ServiceNow (ex: sc_task, incident)"
    )
    record_number: str = Field(
        ...,
        description="Número do registro (ex: SCTASK0012345, INC0010055)"
    )
    sent_at: datetime = Field(
        ...,
        description="Data e hora de envio do evento em formato ISO 8601"
    )
    priority: Optional[str] = Field(
        None,
        description="Prioridade do chamado (ex: 2)"
    )
    short_description: str = Field(
        ...,
        min_length=1,
        description="Resumo do chamado"
    )
    description: Optional[str] = Field(
        None,
        description="Descrição detalhada do chamado"
    )
    ritm: Optional[str] = Field(
        None,
        description="Número da RITM associada (ex: RITM0045678)"
    )
    catalog_item: Optional[str] = Field(
        None,
        description="Nome do item de catálogo associado"
    )
    requested_for: Optional[str] = Field(
        None,
        description="Usuário solicitante do serviço"
    )
    asset: Optional[str] = Field(
        "",
        description="Ativo vinculado ao chamado, se houver"
    )
    attachments: List[Any] = Field(
        default_factory=list,
        description="Lista de anexos do chamado"
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "schema_version": "1.0",
                "event_id": "550e8400-e29b-41d4-a716-446655440000",
                "event_type": "record.assigned",
                "source_table": "sc_task",
                "record_number": "SCTASK0012345",
                "sent_at": "2026-11-26T15:00:00Z",
                "priority": "2",
                "short_description": "Teste de integração",
                "description": "Chamado enviado para fornecedor",
                "ritm": "RITM0045678",
                "catalog_item": "Teste",
                "requested_for": "usuario",
                "asset": "",
                "attachments": []
            }
        }
    }


class ServiceNowUpdatePayload(BaseModel):
    """
    Modelo Pydantic mapeado para o PATCH de atualização enviado pelo fornecedor/ServiceNow.
    """
    schema_version: str = Field(
        ...,
        description="Versão do schema (ex: 1.0)"
    )
    event_id: str = Field(
        ...,
        description="UUID gerado pelo fornecedor/evento"
    )
    supplier_ticket: Optional[str] = Field(
        None,
        description="Identificador do chamado no sistema do fornecedor (ex: FORN-12345)"
    )
    state: Optional[str] = Field(
        None,
        description="Novo estado da tarefa (ex: work_in_progress, closed_complete)"
    )
    work_notes: Optional[str] = Field(
        None,
        description="Notas de trabalho adicionadas"
    )
    close_code: Optional[str] = Field(
        None,
        description="Código de encerramento, se aplicável"
    )
    close_notes: Optional[str] = Field(
        None,
        description="Notas de encerramento, se aplicável"
    )
    sent_at: datetime = Field(
        ...,
        description="Data e hora do envio do evento em formato ISO 8601"
    )

# -------------------------------------------------------------------
# Endpoint de Autenticação (Handshake OAuth 2.0 JWT Bearer)
# -------------------------------------------------------------------


# 5. Rota para consultar os logs registrados
@app.get("/api/v1/logs")
async def get_logs(limit: int = 50):
    """Retorna os logs registrados do mais recente para o mais antigo."""
    logs_list = list(LOGS_BUFFER)
    return {
        "total": len(logs_list),
        "logs": logs_list[:limit],
    }

from app.security import (
    validate_client_credentials,
    validate_servicenow_jwt_assertion,
    create_access_token,
    verify_bearer_access_token
)

# ...

@app.post(
    "/api/v1/oauth/token",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Emissão de Access Token via Assertion JWT",
    tags=["Autenticacao OAuth2"]
)
async def issue_access_token(
    grant_type: str = Form(...),
    assertion: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...)
):
    """
    Handshake OAuth 2.0 JWT Bearer:
    1. Valida grant_type, client_id e client_secret.
    2. Valida assinatura RS256, expiração (exp) e unicidade (jti) da assertion JWT.
    3. Retorna um Access Token de sessão para as próximas requisições.
    """

    if grant_type != "urn:ietf:params:oauth:grant-type:jwt-bearer":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="grant_type inválido. Esperado 'urn:ietf:params:oauth:grant-type:jwt-bearer'."
        )

    # 1. Valida client_id e client_secret do formulário
    validate_client_credentials(client_id=client_id, client_secret=client_secret)

    # 2. Valida assinatura da assertion JWT, expiração e jti
    jwt_claims = validate_servicenow_jwt_assertion(assertion)

    # 3. Gera o token de acesso usando 'sub' do JWT ou o 'client_id' como identificador
    client_sub = jwt_claims.get("sub") or client_id
    access_token = create_access_token(
        data={
            "sub": client_sub,
            "iss": "receptive_supplier_api",
            "assertion_jti": jwt_claims.get("jti")
        }
    )

    return TokenResponse(
        access_token=access_token,
        token_type="Bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )

# -------------------------------------------------------------------
# Endpoints Receptivos Protegidos por Token Bearer
# -------------------------------------------------------------------

@app.post(
    "/api/v1/requisicoes",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(verify_bearer_access_token)],
    summary="1. Receber Novo Chamado do ServiceNow",
    tags=["Integracao ServiceNow Receptiva"]
)
async def receive_from_servicenow(
        payload: ServiceNowReceivePayload,
        token_claims: dict = Depends(verify_bearer_access_token)
):
    """
    ENDPOINT RECEPTIVO (POST):
    Recebe novos chamados vindos do ServiceNow. Exige Access Token válido.
    """
    numero_registro = payload.record_number  # ex: "SCTASK0012345"
    tabela_origem = payload.source_table  # ex: "sc_task"
    ritm_associada = payload.ritm  # ex: "RITM0045678"
    tipo_evento = payload.event_type  # ex: "record.assigned"

    # Identificador do cliente extraído do token (opcional)
    usuario_autenticado = token_claims.get("sub", "servicenow_user")

    # Exemplo de lógica interna do fornecedor:
    local_ticket_id = f"FORN-{numero_registro}"

    return {
        "status": "success",
        "message": f"Evento '{tipo_evento}' recebido com sucesso no sistema do fornecedor",
        "event_id": payload.event_id,
        "record_number": numero_registro,
        "local_supplier_id": local_ticket_id,
        "authenticated_user": usuario_autenticado
    }


@app.patch(
    "/api/v1/{table}/{record_number}",
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_bearer_access_token)],
    summary="Atualizar Tarefa/Registro no ServiceNow",
    tags=["Integracao ServiceNow Receptiva"]
)
async def update_servicenow_record(
        table: str,
        record_number: str,
        payload: ServiceNowUpdatePayload,
        token_claims: dict = Depends(verify_bearer_access_token)
):
    """
    ENDPOINT RECEPTIVO (PATCH):
    Atualiza uma tarefa/registro no sistema do fornecedor. Exige Access Token válido.
    """
    return {
        "status": "success",
        "message": f"Registro {record_number} na tabela {table} atualizado com sucesso",
        "table": table,
        "record_number": record_number,
        "event_id": payload.event_id,
        "supplier_ticket": payload.supplier_ticket,
        "state": payload.state,
        "authenticated_user": token_claims.get("sub")
    }




# Mapeamento de mensagens padrão para os códigos suportados
ERROR_MESSAGES = {
    429: "Too Many Requests - Limite de requisições excedido.",
    500: "Internal Server Error - Erro interno simulado no servidor.",
    501: "Not Implemented - Funcionalidade não implementada.",
    502: "Bad Gateway - Resposta inválida do servidor upstream.",
    503: "Service Unavailable - Serviço temporariamente indisponível.",
    504: "Gateway Timeout - Tempo limite esgotado ao aguardar resposta.",
}

@app.api_route(
    "/api/v1/simular-erro/{code}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    summary="Simular erros HTTP 429 e 5XX",
    tags=["Testes"]
)
async def simulate_http_error(
    code: int = Path(
        ...,
        description="Código HTTP a ser simulado (429 ou 500-599)",
        examples=[429, 500, 502, 503, 504]
    )
):
    """
    Simula retornos de falha para testar políticas de Retry do ServiceNow:
    - Aceita `429` (Too Many Requests) e qualquer código `5XX` (500 a 599).
    - Aceita qualquer método HTTP (GET, POST, PATCH, etc.).
    """
    is_valid_5xx = 500 <= code <= 599
    if code != 429 and not is_valid_5xx:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Código inválido para simulação. Informe 429 ou um código entre 500 e 599."
        )

    # Se for 500 e você quiser acionar o seu @app.exception_handler(Exception) com traceback:
    if code == 500:
        raise RuntimeError("Simulação intencional de erro 500 via exceção não tratada.")

    headers = {}
    # Para erro 429 (ou 503), envia o cabeçalho Retry-After padrão para clientes HTTP/ServiceNow
    if code in (429, 503):
        headers["Retry-After"] = "30"

    message = ERROR_MESSAGES.get(code, f"Erro HTTP {code} simulado intencionalmente.")

    return JSONResponse(
        status_code=code,
        headers=headers,
        content={
            "status": code,
            "error": message,
            "simulated": True
        }
    )