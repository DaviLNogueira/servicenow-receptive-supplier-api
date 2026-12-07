import jwt
from datetime import datetime, timedelta, timezone
from jwt.exceptions import PyJWTError
from fastapi import HTTPException, Security, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.config import settings

security_scheme = HTTPBearer()

def validate_servicenow_jwt_assertion(assertion_jwt: str) -> dict:
    """
    Valida APENAS a assinatura criptográfica do JWT do ServiceNow via Chave Pública.
    Desativa as verificações de issuer (iss), audience (aud) e subject (sub).
    """
    try:
        # options com verify_iss, verify_aud e verify_sub desativados
        payload = jwt.decode(
            assertion_jwt,
            settings.SERVICENOW_PUBLIC_KEY,
            algorithms=["RS256"],
            options={
                "verify_iss": False,
                "verify_aud": False,
                "verify_sub": False,
                "verify_exp": True  # Mantém apenas a expiração ativa (se quiser desativar também, mude para False)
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
            detail=f"Assertion JWT do ServiceNow inválida (falha na assinatura): {str(e)}"
        )

def create_access_token(data: dict) -> str:
    """
    Gera um Access Token (Bearer Token) interno para o ServiceNow utilizar nas próximas chamadas.
    """
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})

    encoded_jwt = jwt.encode(to_encode, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return encoded_jwt


def verify_bearer_access_token(credentials: HTTPAuthorizationCredentials = Security(security_scheme)) -> dict:
    """
    Fase 2: Valida o Access Token enviado no cabeçalho 'Authorization: Bearer <token>'
    nas chamadas aos endpoints de negócio.
    """
    token = credentials.credentials
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM]
        )
        return payload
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