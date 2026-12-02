import os
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Conteúdo bruto da chave pública vindo da variável de ambiente na Vercel
    SERVICENOW_PUBLIC_KEY_RAW: str = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyBTzWxy9QYG7J8U+JyzF\nOoAy+6vM1XydTV7jkivjFlMappetG+cXkSSSH4sURl9boYUSnV2WnhijWWsFoHRT\nhF/MDMesQEaj+BCqBXZGcaI2rFfGrpaoKqvXkyaT5KELx59dX17zRbDrm47mEuYy\nScrPEWq88OEdvXpRWhp/713yCItHUByw9gAjabxBz/0QhGOwf7deX3uPArmwqM1T\nlGcFnamvVLvIx/TIt25LyWFRJAMxcyJedVK3GGASoUO9Qcs/KCWvJbe2zUfeZICV\nXdHhw1XXmNWqSPe6GcpgrjJtaoiT5YtzvWf2uCtSk0NBa/hoYqq4+WGcSWvUR6f9\n3wIDAQAB\n-----END PUBLIC KEY-----"

    # Configurações para OAuth 2.0 JWT Bearer
    EXPECTED_ISSUER: str = "servicenow_client_id"
    EXPECTED_AUDIENCE: str = "https://sua-api-python.com/oauth/token"
    EXPECTED_SUB: str = "servicenow_user"  # Identificador esperado do usuário/sistema (sub)

    JWT_SECRET_KEY: str = " "
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    @property
    def SERVICENOW_PUBLIC_KEY(self) -> str:
        """
        Retorna a chave pública tratando eventuais quebras de linha codificadas como '\\n'
        no painel de Variáveis de Ambiente da Vercel e limpando aspas espúrias.
        """
        # Tenta ler do Pydantic ou direto do os.getenv como fallback
        raw_key = self.SERVICENOW_PUBLIC_KEY_RAW or os.getenv("SERVICENOW_PUBLIC_KEY_RAW", "")

        if not raw_key.strip():
            raise ValueError(
                "A variável de ambiente SERVICENOW_PUBLIC_KEY_RAW não foi configurada ou está vazia."
            )

        # Remove aspas externas (caso tenham sido coladas no painel) e substitui \n por quebra de linha real
        cleaned_key = raw_key.strip().strip('"').strip("'")
        return cleaned_key.replace("\\n", "\n")

    class Config:
        env_file = ".env"
        extra = "ignore"  # Permite ignorar variáveis do .env que não estejam declaradas na classe


settings = Settings()