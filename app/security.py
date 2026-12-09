import secrets
from collections import deque
from datetime import datetime, timedelta, timezone
import jwt
from jwt.exceptions import PyJWTError
from fastapi import HTTPException, Security, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.config import settings

security_scheme = HTTPBearer()

# Cache em memória dos últimos 500 JTIs utilizados (mitigação básica de replay na mesma instância)
USED_JTIS = deque(maxlen=500)


def validate_client_credentials(client_id: str, client_secret: str) -> None:
    """
    Valida client_id e client_secret enviados no corpo da requisição OAuth2
    usando comparação em tempo constante contra timing attacks.
    """
    valid_id = secrets.compare_digest(client_id, settings.EXPECTED_CLIENT_ID)
    print("----------------------------------------------------------------------------------------------------------")
    print(settings.EXPECTED_CLIENT_ID,client_id)
    print(settings.EXPECTED_CLIENT_SECRET,client_secret)
    print("----------------------------------------------------------------------------------------------------------")
    valid_secret = secrets.compare_digest(client_secret, settings.EXPECTED_CLIENT_SECRET)

    if not (valid_id and valid_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="client_id ou client_secret inválidos."
        )


def validate_servicenow_jwt_assertion(assertion_jwt: str, check_replay: bool = True) -> dict:
    """
    Valida a assinatura RS256 do JWT do ServiceNow, a expiração (exp) e o identificador único (jti).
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
                "verify_exp": True,
                "require": ["exp", "iat", "jti"]  # Exige que essas 3 claims existam no payload
            }
        )

        jti = payload.get("jti")
        if check_replay:
            if jti in USED_JTIS:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail=f"Assertion JWT já utilizada (replay detectado para jti: {jti})."
                )
            USED_JTIS.append(jti)

        return payload

    except HTTPException:
        raise
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="A assertion JWT do ServiceNow está expirada."
        )
    except jwt.MissingRequiredClaimError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Claim obrigatória ausente na assertion JWT: {str(e)}"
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