import os
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    SERVICENOW_PUBLIC_KEY_RAW: str = ""

    # Credenciais do cliente OAuth2 enviadas no Form Body
    EXPECTED_CLIENT_ID: str = " "
    EXPECTED_CLIENT_SECRET: str = " "

    # Configurações do JWT interno gerado pela sua API
    JWT_SECRET_KEY: str = " "
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    @property
    def SERVICENOW_PUBLIC_KEY(self) -> str:
        raw_key = self.SERVICENOW_PUBLIC_KEY_RAW or os.getenv("SERVICENOW_PUBLIC_KEY_RAW", "")

        if not raw_key.strip():
            raise ValueError(
                "A variável de ambiente SERVICENOW_PUBLIC_KEY_RAW não foi configurada ou está vazia."
            )

        cleaned_key = raw_key.strip().strip('"').strip("'")
        return cleaned_key.replace("\\n", "\n")

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()