import secrets
from datetime import datetime, timedelta, timezone
import jwt
from jwt.exceptions import PyJWTError
from fastapi import HTTPException, Security, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.config import settings

security_scheme = HTTPBearer()


def validate_client_credentials(client_id: str, client_secret: str) -> None:
    """
    Valida client_id e client_secret enviados no corpo da requisição OAuth2
    usando comparação em tempo constante contra timing attacks.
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
    Valida apenas a assinatura RS256 e a expiração (exp) do JWT do ServiceNow.
    Ignora iss, aud, sub e não valida nem bloqueia jti.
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
    Gera o Access Token (Bearer Token) interno para o ServiceNow utilizar nas próximas chamadas.
    """
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})

    return jwt.encode(to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def verify_bearer_access_token(credentials: HTTPAuthorizationCredentials = Security(security_scheme)) -> dict:
    """
    Valida o Access Token enviado no cabeçalho 'Authorization: Bearer <token>'.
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