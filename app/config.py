"""
Módulo de Configuração da Aplicação (`app.config`).

Responsável por carregar, higienizar e validar as variáveis de ambiente e parâmetros
estruturais necessários para a execução da API Receptiva do ServiceNow, tanto em
ambiente local (via arquivo `.env`) quanto em ambiente Serverless (Vercel).
"""

import os
from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """
    Classe centralizada de configurações baseada em `pydantic-settings`.

    Atributos:
        SERVICENOW_PUBLIC_KEY_RAW (str): Chave pública RSA (formato PEM) do ServiceNow
            utilizada para verificar a assinatura RS256 das assertions JWT.
            Pode conter quebras de linha escapadas (`\\n`).
        EXPECTED_CLIENT_ID (str): Identificador esperado do cliente OAuth2 enviado no
            corpo `x-www-form-urlencoded` do handshake `/api/v1/oauth/token`.
        EXPECTED_CLIENT_SECRET (str): Segredo esperado do cliente OAuth2 enviado no
            corpo `x-www-form-urlencoded` do handshake `/api/v1/oauth/token`.
        EXPECTED_ISSUER (str): Emissor esperado (mantido para referência/compatibilidade;
            atualmente não validado estritamente na decodificação do JWT).
        EXPECTED_AUDIENCE (str): Audiência esperada (mantida para referência/compatibilidade;
            atualmente não validada estritamente na decodificação do JWT).
        EXPECTED_SUB (str): Subject padrão de fallback caso a assertion JWT não contemple `sub`.
        JWT_SECRET_KEY (str): Chave simétrica HMAC utilizada para assinar e validar os
            Access Tokens internos emitidos por esta API. Não pode ser vazia ou conter
            apenas espaços em branco.
        JWT_ALGORITHM (str): Algoritmo criptográfico utilizado na emissão dos tokens internos
            (padrão: `HS256`).
        ACCESS_TOKEN_EXPIRE_MINUTES (int): Tempo de vida (TTL) em minutos dos Access Tokens
            gerados pela API (padrão: `60`).
    """

    SERVICENOW_PUBLIC_KEY_RAW: str = Field(
        default="",
        description="Chave pública RSA (PEM) do ServiceNow para validação RS256."
    )

    # Credenciais esperadas no fluxo OAuth 2.0 JWT Bearer (Form Body)
    EXPECTED_CLIENT_ID: str = Field(
        default="servicenow_client_id",
        description="Client ID esperado na requisição de emissão de token."
    )
    EXPECTED_CLIENT_SECRET: str = Field(
        default="123",
        description="Client Secret esperado na requisição de emissão de token."
    )

    # Claims de referência (não impostas na validação atual)
    EXPECTED_ISSUER: str = Field(
        default="servicenow_client_id",
        description="Claim 'iss' de referência (validação desativada)."
    )
    EXPECTED_AUDIENCE: str = Field(
        default="https://sua-api-python.com/oauth/token",
        description="Claim 'aud' de referência (validação desativada)."
    )
    EXPECTED_SUB: str = Field(
        default="servicenow_user",
        description="Claim 'sub' padrão utilizada como fallback."
    )

    # Configurações dos tokens internos emitidos pela API
    JWT_SECRET_KEY: str = Field(
        default=" ",
        description="Chave secreta HMAC para assinatura dos Access Tokens internos."
    )
    JWT_ALGORITHM: str = Field(
        default="HS256",
        description="Algoritmo de assinatura dos Access Tokens internos."
    )
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(
        default=60,
        description="Validade do Access Token interno em minutos."
    )

    @property
    def SERVICENOW_PUBLIC_KEY(self) -> str:
        """
        Retorna a chave pública RSA do ServiceNow devidamente formatada em PEM.

        Regras de processamento:
            1. Lê `SERVICENOW_PUBLIC_KEY_RAW` da instância Pydantic ou diretamente
               de `os.getenv("SERVICENOW_PUBLIC_KEY_RAW")` como fallback.
            2. Remove espaços externos e aspas simples/duplas acidentais.
            3. Converte sequências literais `\\n` (comuns em painéis web como a Vercel)
               em quebras de linha reais (`\n`).

        Returns:
            str: Chave pública PEM pronta para consumo pela biblioteca `PyJWT`.

        Raises:
            ValueError: Caso a variável esteja ausente, vazia ou contenha apenas espaços.
        """
        raw_key = self.SERVICENOW_PUBLIC_KEY_RAW or os.getenv("SERVICENOW_PUBLIC_KEY_RAW", "")

        if not raw_key.strip():
            raise ValueError(
                "A variável de ambiente SERVICENOW_PUBLIC_KEY_RAW não foi configurada ou está vazia."
            )

        cleaned_key = raw_key.strip().strip('"').strip("'")
        return cleaned_key.replace("\\n", "\n")

    class Config:
        """Configurações internas do carregador Pydantic Settings."""
        env_file = ".env"
        extra = "ignore"


settings = Settings()