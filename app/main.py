"""
Módulo Principal da Aplicação (`app.main`).

Define a instância FastAPI, middlewares de interceptação/log de requisições,
tratador global de exceções, modelos Pydantic (schemas OpenAPI) e todas as rotas
de autenticação, integração receptiva com o ServiceNow, observabilidade e simulação
de falhas HTTP.

Compatibilidade OpenAPI / Swagger:
    - Documentação interativa disponível em `/docs` (Swagger UI) e `/redoc` (ReDoc).
    - Schema JSON OpenAPI 3.1 disponível em `/openapi.json`.
"""

import json
import logging
import traceback
from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs

import jwt
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings
from app.security import (
    create_access_token,
    validate_client_credentials,
    validate_servicenow_jwt_assertion,
    verify_bearer_access_token,
)

# Configuração do logger padrão da aplicação
logger = logging.getLogger(__name__)

# Buffer circular em memória para armazenar as últimas 100 requisições HTTP recebidas
LOGS_BUFFER: deque = deque(maxlen=100)

# Metadados das tags utilizadas para organizar os endpoints no Swagger UI / OpenAPI
OPENAPI_TAGS = [
    {
        "name": "Autenticacao OAuth2",
        "description": "Endpoints responsáveis pelo handshake OAuth 2.0 JWT Bearer e emissão de Access Tokens."
    },
    {
        "name": "Integracao ServiceNow Receptiva",
        "description": "Endpoints protegidos que recebem abertura e atualização de registros/tarefas vindos do ServiceNow."
    },
    {
        "name": "Observabilidade e Diagnostico",
        "description": "Endpoints auxiliares para inspeção em tempo real das requisições recebidas pela API."
    },
    {
        "name": "Testes e Simulacao",
        "description": "Endpoints para simulação controlada de erros HTTP (429 e 5XX) visando testes de resiliência e retry."
    },
]


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Middleware HTTP para captura, decodificação e registro em memória das requisições.

    Comportamento:
        1. Ignora requisições destinadas a `/api/v1/logs` para evitar autorreferência e poluição do buffer.
        2. Extrai método, URL, path e headers da requisição.
        3. Decodifica (sem verificar assinatura) tokens JWT presentes no header `Authorization: Bearer`
           ou no campo `assertion` de corpos `application/x-www-form-urlencoded`.
        4. Interpreta o corpo da requisição (`application/json`, `application/x-www-form-urlencoded` ou texto bruto).
        5. Armazena o objeto parseado em `request.state.parsed_body` para reutilização segura nas rotas
           (evitando bloqueios/deadlocks de leitura dupla de stream no `BaseHTTPMiddleware`).
        6. Registra a entrada estruturada no início de `LOGS_BUFFER` e imprime no `stdout`.
    """

    async def dispatch(self, request: Request, call_next):
        """
        Intercepta cada requisição HTTP antes de atingir o roteador FastAPI.

        Args:
            request (Request): Objeto da requisição HTTP recebida.
            call_next (Callable): Função que encaminha a requisição para o próximo middleware ou rota.

        Returns:
            Response: Resposta HTTP produzida pela aplicação.
        """
        if request.url.path == "/api/v1/logs":
            return await call_next(request)

        method = request.method
        url = str(request.url)
        path = request.url.path
        headers = dict(request.headers)

        decoded_token: Any = None

        # 1. Tenta decodificar o JWT enviado no cabeçalho Authorization
        auth_header = request.headers.get("authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1]
            try:
                decoded_token = jwt.decode(token, options={"verify_signature": False})
            except Exception as exc:
                decoded_token = f"Erro ao decodificar token do Header: {str(exc)}"

        # 2. Lê e interpreta o corpo da requisição
        body_bytes = await request.body()
        body_str = body_bytes.decode("utf-8", errors="ignore") if body_bytes else ""
        body: Any = None

        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            try:
                body = json.loads(body_str) if body_str else None
            except Exception:
                body = body_str
        elif "application/x-www-form-urlencoded" in content_type:
            parsed_form = parse_qs(body_str)
            body = {k: v[0] if len(v) == 1 else v for k, v in parsed_form.items()}
        else:
            body = body_str if body_str else None

        # 3. Se não havia Bearer token no header, tenta decodificar o campo 'assertion' do formulário
        if not decoded_token and isinstance(body, dict):
            assertion_token = body.get("assertion")
            if assertion_token:
                try:
                    decoded_token = jwt.decode(assertion_token, options={"verify_signature": False})
                except Exception as exc:
                    decoded_token = f"Erro ao decodificar assertion: {str(exc)}"

        # Disponibiliza o corpo já parseado no estado da requisição para evitar re-leitura de stream
        request.state.parsed_body = body

        log_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "method": method,
            "path": path,
            "url": url,
            "headers": headers,
            "decoded_token": decoded_token,
            "body": body,
        }

        LOGS_BUFFER.appendleft(log_entry)
        print(f"[LOGGED REQUEST] {json.dumps(log_entry, default=str, ensure_ascii=False)}")

        return await call_next(request)


# Inicialização da aplicação FastAPI com metadados completos para OpenAPI/Swagger
app = FastAPI(
    title="API Receptiva do Fornecedor Externo (Integração ServiceNow)",
    description=(
        "Serviço RESTful construído em FastAPI para atuar como receptor de eventos e "
        "chamados originados na plataforma ServiceNow.\n\n"
        "### Fluxo de Autenticação\n"
        "1. Realize o handshake OAuth 2.0 JWT Bearer em **`POST /api/v1/oauth/token`** enviando "
        "`grant_type`, `assertion` (JWT assinado pelo ServiceNow com RS256), `client_id` e `client_secret`.\n"
        "2. Utilize o `access_token` retornado no cabeçalho **`Authorization: Bearer <token>`** "
        "para consumir as rotas protegidas (`/api/v1/requisicoes` e `/api/v1/{table}/{record_number}`)."
    ),
    version="1.0.0",
    openapi_tags=OPENAPI_TAGS,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

app.add_middleware(RequestLoggingMiddleware)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """
    Interceptador global de exceções não tratadas (HTTP 500 Internal Server Error).

    Registra a mensagem e o stack trace completo no logger da aplicação (visível nos
    Runtime Logs da Vercel) e retorna uma resposta JSON padronizada em vez de HTML.

    Args:
        request (Request): Requisição HTTP que originou a falha.
        exc (Exception): Exceção Python não capturada pelos handlers específicos.

    Returns:
        JSONResponse: Resposta HTTP 500 estruturada contendo `status`, `error_type`,
            `message`, `detail` e `path`.
    """
    logger.error(f"Erro na rota {request.method} {request.url.path}: {str(exc)}")
    logger.error(traceback.format_exc())

    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "status": 500,
            "error_type": exc.__class__.__name__,
            "message": "Erro interno no servidor.",
            "detail": str(exc),
            "path": request.url.path,
        },
    )


# ===================================================================
# Modelos Pydantic (Schemas de Entrada, Saída e Erro para OpenAPI)
# ===================================================================


class ErrorDetailResponse(BaseModel):
    """Schema padrão de erro retornado pelas validações `HTTPException` do FastAPI."""
    detail: str = Field(..., description="Descrição legível do motivo da falha.")


class InternalServerErrorResponse(BaseModel):
    """Schema retornado pelo `global_exception_handler` em falhas internas (HTTP 500)."""
    status: int = Field(500, description="Código de status HTTP.")
    error_type: str = Field(..., description="Nome da classe da exceção Python ocorrida.")
    message: str = Field(..., description="Mensagem genérica do erro interno.")
    detail: str = Field(..., description="Detalhe técnico da exceção.")
    path: str = Field(..., description="Caminho da rota onde ocorreu o erro.")


class TokenResponse(BaseModel):
    """Schema de resposta bem-sucedida da emissão de Access Token OAuth 2.0."""
    access_token: str = Field(
        ...,
        description="Token JWT assinado pela API para autenticação Bearer nas rotas de negócio.",
        examples=["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."]
    )
    token_type: str = Field(
        default="Bearer",
        description="Tipo do token emitido (sempre 'Bearer').",
        examples=["Bearer"]
    )
    expires_in: int = Field(
        ...,
        description="Tempo de validade do token em segundos.",
        examples=[3600]
    )


class ServiceNowReceivePayload(BaseModel):
    """
    Payload JSON enviado pelo ServiceNow para criação/encaminhamento de chamado.

    Mapeia os campos estruturais de eventos provenientes de tabelas como `sc_task` ou `incident`.
    """
    schema_version: str = Field(
        ...,
        description="Versão do contrato/schema do payload (ex.: '1.0')."
    )
    event_id: str = Field(
        ...,
        description="Identificador único (UUID) do evento gerado pelo ServiceNow."
    )
    event_type: str = Field(
        ...,
        description="Classificação do evento disparado (ex.: 'record.assigned', 'record.created')."
    )
    source_table: str = Field(
        ...,
        description="Nome técnico da tabela de origem no ServiceNow (ex.: 'sc_task', 'incident')."
    )
    record_number: str = Field(
        ...,
        description="Número identificador do registro no ServiceNow (ex.: 'SCTASK0012345')."
    )
    sent_at: datetime = Field(
        ...,
        description="Data e hora UTC de emissão do evento no formato ISO 8601."
    )
    priority: Optional[str] = Field(
        None,
        description="Nível de prioridade do chamado (ex.: '1', '2', '3')."
    )
    short_description: str = Field(
        ...,
        min_length=1,
        description="Resumo obrigatório do chamado (mínimo 1 caractere)."
    )
    description: Optional[str] = Field(
        None,
        description="Descrição detalhada do chamado ou solicitação."
    )
    ritm: Optional[str] = Field(
        None,
        description="Número do Requested Item (RITM) vinculado, quando aplicável (ex.: 'RITM0045678')."
    )
    catalog_item: Optional[str] = Field(
        None,
        description="Nome do item de catálogo que originou a tarefa."
    )
    requested_for: Optional[str] = Field(
        None,
        description="Identificador ou nome do usuário solicitante."
    )
    asset: Optional[str] = Field(
        "",
        description="Identificador do ativo (CI/Asset) associado ao chamado."
    )
    attachments: List[Any] = Field(
        default_factory=list,
        description="Lista de metadados ou referências de anexos vinculados ao chamado."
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


class ServiceNowReceiveResponse(BaseModel):
    """Schema de resposta de sucesso ao registrar um novo chamado do ServiceNow."""
    status: str = Field(..., examples=["success"])
    message: str = Field(..., examples=["Evento 'record.assigned' recebido com sucesso no sistema do fornecedor"])
    event_id: str = Field(..., examples=["550e8400-e29b-41d4-a716-446655440000"])
    record_number: str = Field(..., examples=["SCTASK0012345"])
    local_supplier_id: str = Field(..., examples=["FORN-SCTASK0012345"])
    authenticated_user: str = Field(..., examples=["servicenow_client_id"])


class ServiceNowUpdatePayload(BaseModel):
    """
    Payload JSON enviado via `PATCH` para atualizar o status ou notas de um registro.
    """
    schema_version: str = Field(
        ...,
        description="Versão do contrato/schema do payload (ex.: '1.0')."
    )
    event_id: str = Field(
        ...,
        description="Identificador único (UUID) do evento de atualização."
    )
    supplier_ticket: Optional[str] = Field(
        None,
        description="Código do chamado no sistema do fornecedor (ex.: 'FORN-SCTASK0012345')."
    )
    state: Optional[str] = Field(
        None,
        description="Novo estado da tarefa (ex.: 'work_in_progress', 'closed_complete')."
    )
    work_notes: Optional[str] = Field(
        None,
        description="Anotações técnicas de trabalho adicionadas ao registro."
    )
    close_code: Optional[str] = Field(
        None,
        description="Código de encerramento/resolução, aplicável quando concluído."
    )
    close_notes: Optional[str] = Field(
        None,
        description="Justificativa ou notas finais de encerramento."
    )
    sent_at: datetime = Field(
        ...,
        description="Data e hora UTC de emissão da atualização no formato ISO 8601."
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "schema_version": "1.0",
                "event_id": "660e8400-e29b-41d4-a716-446655440111",
                "supplier_ticket": "FORN-SCTASK0012345",
                "state": "work_in_progress",
                "work_notes": "Atendimento iniciado pela equipe técnica do fornecedor.",
                "close_code": None,
                "close_notes": None,
                "sent_at": "2026-11-26T16:30:00Z"
            }
        }
    }


class ServiceNowUpdateResponse(BaseModel):
    """Schema de resposta de sucesso para atualização (`PATCH`) de registro."""
    status: str = Field(..., examples=["success"])
    message: str = Field(..., examples=["Registro SCTASK0012345 na tabela sc_task atualizado com sucesso"])
    table: str = Field(..., examples=["sc_task"])
    record_number: str = Field(..., examples=["SCTASK0012345"])
    event_id: str = Field(..., examples=["660e8400-e29b-41d4-a716-446655440111"])
    supplier_ticket: Optional[str] = Field(None, examples=["FORN-SCTASK0012345"])
    state: Optional[str] = Field(None, examples=["work_in_progress"])
    authenticated_user: Optional[str] = Field(None, examples=["servicenow_client_id"])


class LogsResponse(BaseModel):
    """Schema de resposta do endpoint de consulta de logs em memória."""
    total: int = Field(..., description="Quantidade total de registros armazenados atualmente no buffer.")
    logs: List[Dict[str, Any]] = Field(..., description="Lista de requisições capturadas (mais recentes primeiro).")


# ===================================================================
# Endpoints de Observabilidade e Diagnóstico
# ===================================================================


@app.get(
    "/api/v1/logs",
    response_model=LogsResponse,
    status_code=status.HTTP_200_OK,
    summary="Consultar Histórico de Requisições Recebidas",
    tags=["Observabilidade e Diagnostico"],
    responses={
        200: {"description": "Lista de logs recuperada com sucesso do buffer em memória."}
    },
)
async def get_logs(
    limit: int = Query(
        default=50,
        ge=1,
        le=100,
        description="Quantidade máxima de registros de log a retornar (entre 1 e 100)."
    )
) -> LogsResponse:
    """
    Retorna os últimos logs de requisições HTTP capturados pelo `RequestLoggingMiddleware`.

    Observações:
        - Os dados são mantidos apenas em memória volátil (`LOGS_BUFFER`, limite de 100 itens).
        - Em ambientes Serverless (Vercel), o histórico pode ser reiniciado em caso de *cold start*.
        - Chamadas feitas a esta própria rota não são gravadas no buffer.
    """
    logs_list = list(LOGS_BUFFER)
    return LogsResponse(
        total=len(logs_list),
        logs=logs_list[:limit],
    )


# ===================================================================
# Endpoint de Autenticação (Handshake OAuth 2.0 JWT Bearer)
# ===================================================================


@app.post(
    "/api/v1/oauth/token",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Emissão de Access Token via Assertion JWT",
    tags=["Autenticacao OAuth2"],
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/x-www-form-urlencoded": {
                    "schema": {
                        "type": "object",
                        "required": ["grant_type", "assertion", "client_id", "client_secret"],
                        "properties": {
                            "grant_type": {
                                "type": "string",
                                "example": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                "description": "Tipo de concessão OAuth 2.0 obrigatório."
                            },
                            "assertion": {
                                "type": "string",
                                "example": "eyJraWQiOiJXeW50ZWNoSnd0S2V5IiwidHlwIjoiSldUIiwiYWxnIjoiUlMyNTYifQ...",
                                "description": "Token JWT assinado pelo ServiceNow usando algoritmo RS256."
                            },
                            "client_id": {
                                "type": "string",
                                "example": "servicenow_client_id",
                                "description": "Identificador do cliente OAuth2."
                            },
                            "client_secret": {
                                "type": "string",
                                "example": "123",
                                "description": "Segredo do cliente OAuth2."
                            },
                        },
                    }
                }
            },
        }
    },
    responses={
        200: {"description": "Handshake concluído. Access Token emitido com sucesso."},
        400: {"model": ErrorDetailResponse, "description": "Formato de corpo inválido ou `grant_type` incorreto."},
        401: {"model": ErrorDetailResponse, "description": "Credenciais de cliente inválidas, assertion expirada ou assinatura RS256 inválida."},
        422: {"model": ErrorDetailResponse, "description": "Um ou mais campos obrigatórios ausentes no formulário."},
        500: {"model": InternalServerErrorResponse, "description": "Erro interno de configuração (ex.: chave pública ausente ou `JWT_SECRET_KEY` vazia)."},
    },
)
async def issue_access_token(request: Request) -> TokenResponse:
    """
    Executa o handshake **OAuth 2.0 JWT Bearer** (`RFC 7523`) para autenticar o ServiceNow.

    **Formato esperado da requisição:** `application/x-www-form-urlencoded`

    **Parâmetros obrigatórios no corpo (Form Data):**
    - `grant_type` *(str)*: Deve ser exatamente `"urn:ietf:params:oauth:grant-type:jwt-bearer"`.
    - `assertion` *(str)*: JWT assinado pela chave privada do ServiceNow (`RS256`).
    - `client_id` *(str)*: Identificador do cliente configurado em `EXPECTED_CLIENT_ID`.
    - `client_secret` *(str)*: Segredo do cliente configurado em `EXPECTED_CLIENT_SECRET`.

    **Fluxo de validação:**
    1. Recupera o dicionário previamente parseado pelo `RequestLoggingMiddleware` em `request.state.parsed_body`.
    2. Verifica a presença de todos os campos obrigatórios (`422` se ausentes).
    3. Valida o valor exato de `grant_type` (`400` se inválido).
    4. Valida `client_id` e `client_secret` via comparação em tempo constante (`401` se divergentes).
    5. Valida a assinatura `RS256` e a expiração (`exp`) da `assertion` JWT (`401` se inválida/expirada).
    6. Gera e retorna um `access_token` interno (`HS256`) válido por `ACCESS_TOKEN_EXPIRE_MINUTES`.
    """
    form_data = getattr(request.state, "parsed_body", None)

    if not isinstance(form_data, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Formato de corpo inválido. Esperado application/x-www-form-urlencoded."
        )

    grant_type = form_data.get("grant_type")
    assertion = form_data.get("assertion")
    client_id = form_data.get("client_id")
    client_secret = form_data.get("client_secret")

    if not all([grant_type, assertion, client_id, client_secret]):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Campos obrigatórios ausentes: grant_type, assertion, client_id e client_secret."
        )

    if grant_type != "urn:ietf:params:oauth:grant-type:jwt-bearer":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="grant_type inválido. Esperado 'urn:ietf:params:oauth:grant-type:jwt-bearer'."
        )

    # 1. Valida credenciais do cliente OAuth2
    validate_client_credentials(client_id=str(client_id), client_secret=str(client_secret))

    # 2. Valida assinatura RS256 e expiração da assertion JWT do ServiceNow
    jwt_claims = validate_servicenow_jwt_assertion(str(assertion))

    # 3. Emite Access Token interno usando 'sub' do JWT ou o 'client_id' como fallback
    client_sub = jwt_claims.get("sub") or str(client_id)
    access_token = create_access_token(
        data={
            "sub": client_sub,
            "iss": "receptive_supplier_api",
            "assertion_jti": jwt_claims.get("jti"),
        }
    )

    return TokenResponse(
        access_token=access_token,
        token_type="Bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


# ===================================================================
# Endpoints Receptivos Protegidos por Token Bearer
# ===================================================================


@app.post(
    "/api/v1/requisicoes",
    response_model=ServiceNowReceiveResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Receber Novo Chamado do ServiceNow",
    tags=["Integracao ServiceNow Receptiva"],
    responses={
        201: {"description": "Chamado recebido e registrado com identificador local do fornecedor."},
        401: {"model": ErrorDetailResponse, "description": "Access Token ausente, expirado ou inválido."},
        422: {"description": "Payload JSON inválido ou campos obrigatórios ausentes."},
        500: {"model": InternalServerErrorResponse, "description": "Erro interno inesperado durante o processamento."},
    },
)
async def receive_from_servicenow(
    payload: ServiceNowReceivePayload,
    token_claims: dict = Depends(verify_bearer_access_token),
) -> ServiceNowReceiveResponse:
    """
    Recebe a criação ou atribuição de um novo registro/chamado vindo do ServiceNow.

    **Autenticação:** Obrigatória via header `Authorization: Bearer <access_token>`.

    **Comportamento:**
    - Valida o contrato do payload conforme o schema `ServiceNowReceivePayload`.
    - Extrai o identificador do cliente autenticado (`sub` do token).
    - Gera um identificador local correlacionado no formato `FORN-{record_number}`.
    - Retorna HTTP `201 Created` confirmando o recebimento do evento.
    """
    numero_registro = payload.record_number
    tipo_evento = payload.event_type
    usuario_autenticado = token_claims.get("sub", "servicenow_user")
    local_ticket_id = f"FORN-{numero_registro}"

    return ServiceNowReceiveResponse(
        status="success",
        message=f"Evento '{tipo_evento}' recebido com sucesso no sistema do fornecedor",
        event_id=payload.event_id,
        record_number=numero_registro,
        local_supplier_id=local_ticket_id,
        authenticated_user=usuario_autenticado,
    )


@app.patch(
    "/api/v1/{table}/{record_number}",
    response_model=ServiceNowUpdateResponse,
    status_code=status.HTTP_200_OK,
    summary="Atualizar Tarefa/Registro no Sistema do Fornecedor",
    tags=["Integracao ServiceNow Receptiva"],
    responses={
        200: {"description": "Atualização processada com sucesso."},
        401: {"model": ErrorDetailResponse, "description": "Access Token ausente, expirado ou inválido."},
        422: {"description": "Payload JSON inválido ou campos obrigatórios ausentes."},
        500: {"model": InternalServerErrorResponse, "description": "Erro interno inesperado durante o processamento."},
    },
)
async def update_servicenow_record(
    payload: ServiceNowUpdatePayload,
    table: str = Path(..., description="Nome da tabela de origem no ServiceNow (ex.: 'sc_task', 'incident').", examples=["sc_task"]),
    record_number: str = Path(..., description="Número do registro no ServiceNow (ex.: 'SCTASK0012345').", examples=["SCTASK0012345"]),
    token_claims: dict = Depends(verify_bearer_access_token),
) -> ServiceNowUpdateResponse:
    """
    Recebe atualizações de estado, notas de trabalho ou encerramento de um registro existente.

    **Autenticação:** Obrigatória via header `Authorization: Bearer <access_token>`.

    **Parâmetros de Rota:**
    - `table` *(str)*: Tabela de origem no ServiceNow (ex.: `sc_task`, `incident`).
    - `record_number` *(str)*: Número do registro a ser atualizado (ex.: `SCTASK0012345`).
    """
    return ServiceNowUpdateResponse(
        status="success",
        message=f"Registro {record_number} na tabela {table} atualizado com sucesso",
        table=table,
        record_number=record_number,
        event_id=payload.event_id,
        supplier_ticket=payload.supplier_ticket,
        state=payload.state,
        authenticated_user=token_claims.get("sub"),
    )


# ===================================================================
# Endpoint de Simulação de Erros HTTP (429 e 5XX)
# ===================================================================

ERROR_MESSAGES: Dict[int, str] = {
    429: "Too Many Requests - Limite de requisições excedido.",
    500: "Internal Server Error - Erro interno simulado no servidor.",
    501: "Not Implemented - Funcionalidade não implementada.",
    502: "Bad Gateway - Resposta inválida do servidor upstream.",
    503: "Service Unavailable - Serviço temporariamente indisponível.",
    504: "Gateway Timeout - Tempo limite esgotado ao aguardar resposta.",
}


@app.api_route(
    "/api/v1/simulate-error/{code}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    summary="Simular Erros HTTP 429 e 5XX",
    tags=["Testes e Simulacao"],
    responses={
        400: {"model": ErrorDetailResponse, "description": "Código informado fora do intervalo permitido (429 ou 500-599)."},
        429: {"description": "Simulação de Rate Limit com header `Retry-After: 30`."},
        500: {"model": InternalServerErrorResponse, "description": "Simulação de erro interno via exceção não tratada."},
        502: {"description": "Simulação de Bad Gateway."},
        503: {"description": "Simulação de Service Unavailable com header `Retry-After: 30`."},
        504: {"description": "Simulação de Gateway Timeout."},
    },
)
async def simulate_http_error(
    code: int = Path(
        ...,
        description="Código de status HTTP a simular. Aceita `429` ou valores entre `500` e `599`.",
        examples=[429, 500, 502, 503, 504],
    )
) -> JSONResponse:
    """
    Simula falhas HTTP controladas para validar políticas de retentativa (Retry) no ServiceNow.

    **Regras de comportamento:**
    - Aceita qualquer verbo HTTP (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
    - Se `code == 500`, dispara intencionalmente um `RuntimeError` para acionar o
      `global_exception_handler` e testar o registro de stack trace nos logs.
    - Se `code` for `429` ou `503`, inclui o cabeçalho HTTP `Retry-After: 30`.
    - Se `code` não for `429` nem estiver entre `500` e `599`, retorna HTTP `400 Bad Request`.
    """
    is_valid_5xx = 500 <= code <= 599
    if code != 429 and not is_valid_5xx:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Código inválido para simulação. Informe 429 ou um código entre 500 e 599.",
        )

    if code == 500:
        raise RuntimeError("Simulação intencional de erro 500 via exceção não tratada.")

    headers: Dict[str, str] = {}
    if code in (429, 503):
        headers["Retry-After"] = "30"

    message = ERROR_MESSAGES.get(code, f"Erro HTTP {code} simulado intencionalmente.")

    return JSONResponse(
        status_code=code,
        headers=headers,
        content={
            "status": code,
            "error": message,
            "simulated": True,
        },
    )