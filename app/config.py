import os
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Campo antigo preservado para compatibilidade com o .env existente
    SERVICENOW_WEBHOOK_BEARER_TOKEN: str = "seu_token_secreto_compartilhado_aqui"

    # Novas configurações para OAuth 2.0 JWT Bearer
    SERVICENOW_PUBLIC_KEY_PATH: str = "public.pem"
    EXPECTED_ISSUER: str = "servicenow_client_id"
    EXPECTED_AUDIENCE: str = "https://sua-api-python.com/oauth/token"

    JWT_SECRET_KEY: str = "sua_chave_secreta_interna_muito_segura_12345"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    @property
    def SERVICENOW_PUBLIC_KEY(self) -> str:
        if not os.path.exists(self.SERVICENOW_PUBLIC_KEY_PATH):
            raise FileNotFoundError(f"Chave pública não encontrada em: {self.SERVICENOW_PUBLIC_KEY_PATH}")
        with open(self.SERVICENOW_PUBLIC_KEY_PATH, "r") as f:
            return f.read()

    class Config:
        env_file = ".env"
        extra = "ignore"  # Permite ignorar variáveis do .env que não estejam declaradas na classe


settings = Settings()