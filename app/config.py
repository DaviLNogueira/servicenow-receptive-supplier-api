import os

class Settings:
    # Token de autenticação Bearer que o ServiceNow DEVE enviar no cabeçalho HTTP Authorization
    SERVICENOW_WEBHOOK_BEARER_TOKEN: str = os.getenv("SERVICENOW_WEBHOOK_BEARER_TOKEN", "seu_token_secreto_compartilhado_aqui")
    
    # Nome da aplicação / Sistema do Fornecedor
    APP_NAME: str = "API Receptiva do Fornecedor Externo"

settings = Settings()
