"""
Módulo de Segurança e Criptografia (`app.security`).

Responsável por:
1. Validar credenciais de cliente (`client_id` e `client_secret`) em tempo constante.
2. Verificar a assinatura criptográfica (`RS256`) e a expiração (`exp`) de assertions JWT
   enviadas pelo ServiceNow durante o handshake OAuth 2.0 JWT Bearer.
3. Emitir Access Tokens internos assinados com chave simétrica (`HS256`).
4. Validar o cabeçalho `Authorization: Bearer <token>` nas rotas protegidas da API.

Dependências:
    - `PyJWT` (`jwt`): Codificação, decodificação e validação de tokens JWT.
    - `FastAPI Security` (`HTTPBearer`): Extração automática do token Bearer no OpenAPI/Swagger.
    - `app.config.settings`: Chaves criptográficas, algoritmos e parâmetros de expiração.
"""

import secrets
from datetime import datetime, timedelta, timezone
import jwt
from jwt.exceptions import PyJWTError
from fastapi import HTTPException, Security, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.config import settings

# Esquema de segurança registrado no Swagger/OpenAPI para exibir o botão "Authorize" (Bearer)
security_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    description="Access Token JWT obtido através do endpoint POST /api/v1/oauth/token."
)


def validate_client_credentials(client_id: str, client_secret: str) -> None:
    """
    Valida as credenciais `client_id` e `client_secret` enviadas no formulário OAuth2.

    Utiliza `secrets.compare_digest` para evitar ataques de temporização (timing attacks)
    durante a comparação das strings.

    Args:
        client_id (str): Identificador do cliente recebido no corpo da requisição.
        client_secret (str): Segredo do cliente recebido no corpo da requisição.

    Returns:
        None: Retorna `None` quando ambas as credenciais são válidas.

    Raises:
        HTTPException (401 Unauthorized): Quando `client_id` ou `client_secret` não
            correspondem aos valores configurados em `settings.EXPECTED_CLIENT_ID` e
            `settings.EXPECTED_CLIENT_SECRET`.
    """
    valid_id = secrets.compare_digest(client_id, settings.EXPECTED_CLIENT_ID)
    valid_secret = secrets.compare_digest(client_secret, settings.EXPECTED_CLIENT_SECRET)

    if not (valid_id and valid_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="client_id ou client_secret inválidos."
        )


def validate_servicenow_jwt_assertion(assertion_jwt: str) -> dict:
    """
    Valida a assertion JWT enviada pelo ServiceNow no handshake OAuth 2.0.

    Regras de validação aplicadas:
        - Verifica a assinatura assimétrica (`RS256`) utilizando `settings.SERVICENOW_PUBLIC_KEY`.
        - Verifica a data/hora de expiração (`exp`) em UTC (`verify_exp: True`).
        - Desativa explicitamente a validação de `iss`, `aud` e `sub` (`False`).
        - Não realiza verificação ou bloqueio de unicidade de `jti` (replay).

    Args:
        assertion_jwt (str): Token JWT compacto (Header.Payload.Signature) assinado
            pela chave privada do ServiceNow.

    Returns:
        dict: Dicionário contendo as claims decodificadas do payload do JWT
            (ex.: `{"exp": 1796755083, "iat": 1796755023, "jti": "..."}`).

    Raises:
        HTTPException (401 Unauthorized):
            - Se a claim `exp` estiver vencida (`ExpiredSignatureError`).
            - Se a assinatura não conferir com a chave pública, o algoritmo for inválido
              ou o token estiver malformado (`PyJWTError`).
        ValueError: Propagado caso `SERVICENOW_PUBLIC_KEY_RAW` esteja vazia.
    """
    try:
        payload = jwt.decode(
            assertion_jwt,
            settings.SERVICENOW_PUBLIC_KEY,
            algorithms=["RS256"],
            options={
                "verify_iss": False,
                "verify_aud": False,
                "verify_sub": False,
                "verify_exp": True
            }
        )
        return payload

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A assertion JWT do ServiceNow está expirada."
        )
    except PyJWTError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Assertion JWT do ServiceNow inválida: {str(e)}"
        )


def create_access_token(data: dict) -> str:
    """
    Gera um Access Token JWT interno para autenticar chamadas subsequentes do ServiceNow.

    Adiciona automaticamente a claim `exp` calculada a partir do horário UTC atual somado
    a `settings.ACCESS_TOKEN_EXPIRE_MINUTES`.

    Args:
        data (dict): Claims base a serem embutidas no payload do token
            (ex.: `{"sub": "servicenow_client_id", "iss": "receptive_supplier_api"}`).

    Returns:
        str: Token JWT assinado com `settings.JWT_SECRET_KEY` e `settings.JWT_ALGORITHM`.

    Raises:
        jwt.exceptions.InvalidKeyError: Caso `settings.JWT_SECRET_KEY` esteja vazia.
    """
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})

    return jwt.encode(to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def verify_bearer_access_token(
    credentials: HTTPAuthorizationCredentials = Security(security_scheme)
) -> dict:
    """
    Dependência FastAPI para proteção de rotas privadas via Bearer Token.

    Extrai o token do cabeçalho HTTP `Authorization: Bearer <token>`, valida sua
    assinatura simétrica (`settings.JWT_ALGORITHM`) e verifica se não está expirado.

    Args:
        credentials (HTTPAuthorizationCredentials): Objeto injetado automaticamente pelo
            FastAPI contendo o esquema (`Bearer`) e o token bruto (`credentials.credentials`).

    Returns:
        dict: Claims decodificadas do Access Token válido (ex.: `sub`, `iss`, `exp`).

    Raises:
        HTTPException (401 Unauthorized):
            - Se o token estiver expirado (`ExpiredSignatureError`).
            - Se o token possuir assinatura inválida ou estrutura corrompida (`PyJWTError`).
        HTTPException (403 Forbidden / 401): Levantado automaticamente pelo `HTTPBearer`
            caso o cabeçalho `Authorization` esteja ausente.
    """
    token = credentials.credentials
    try:
        return jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM]
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access Token expirado. Realize o handshake via /oauth/token novamente."
        )
    except PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access Token inválido ou ilegível."
        )