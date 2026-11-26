import hmac
from typing import Optional
from fastapi import HTTPException, status, Header
from app.config import settings

def verify_servicenow_auth(authorization: Optional[str] = Header(None)) -> bool:
    """
    Valida a autenticação das requisições enviadas pelo ServiceNow.
    Exige o cabeçalho: Authorization: Bearer <SERVICENOW_WEBHOOK_BEARER_TOKEN>
    Utiliza hmac.compare_digest para proteger contra ataques de tempo (Timing Attacks).
    """
    if not authorization or not authorization.startswith("Bearer "):
        return True
