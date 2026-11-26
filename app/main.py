from datetime import datetime

from fastapi import FastAPI, Depends, HTTPException, status
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any
from app.security import verify_servicenow_auth
from datetime import datetime
from typing import List, Optional, Any

app = FastAPI(
    title="API Receptiva do Fornecedor Externo",
    description="Endpoint receptivo para receber chamados e atualizações originados na ferramenta ServiceNow.",
    version="1.0.0"
)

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
# Endpoints Receptivos (ServiceNow chamando a API do Fornecedor)
# -------------------------------------------------------------------

@app.post(
    "/api/v1/requisicoes",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(verify_servicenow_auth)],
    summary="1. Receber Novo Chamado do ServiceNow",
    tags=["Integracao ServiceNow Receptiva"]
)
async def receive_from_servicenow(payload: ServiceNowReceivePayload):
    numero_registro = payload.record_number  # ex: "SCTASK0012345"
    tabela_origem = payload.source_table  # ex: "sc_task"
    ritm_associada = payload.ritm  # ex: "RITM0045678"
    tipo_evento = payload.event_type  # ex: "record.assigned"

    # Exemplo de lógica interna do fornecedor:
    # Salvar no banco local usando record_number e event_id para evitar duplicidade (Idempotência)
    local_ticket_id = f"FORN-{numero_registro}"

    return {
        "status": "success",
        "message": f"Evento '{tipo_evento}' recebido com sucesso no sistema do fornecedor",
        "event_id": payload.event_id,
        "record_number": numero_registro,
        "local_supplier_id": local_ticket_id
    }

@app.patch(
    "/api/v1/{table}/{record_number}",
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_servicenow_auth)],
    summary="Atualizar Tarefa/Registro no ServiceNow"
)
async def update_servicenow_record(
    table: str,
    record_number: str,
    payload: ServiceNowUpdatePayload
):

    #TODO:enviar dados a caixa aqui invés de dar um return
    """
    ENDPOINT RECEPTIVO (PATCH):
    Atualiza uma tarefa/registro com base na tabela ({table}) e número do registro ({record_number}).
    """
    return {
        "status": "success",
        "message": f"Registro {record_number} na tabela {table} atualizado com sucesso",
        "table": table,
        "record_number": record_number,
        "event_id": payload.event_id,
        "supplier_ticket": payload.supplier_ticket,
        "state": payload.state
    }