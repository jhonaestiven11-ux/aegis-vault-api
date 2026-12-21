import os


class Settings:
    APP_NAME: str = "Aegis Vault API"
    APP_ENV: str = os.getenv("APP_ENV", "local")
    VULN_MODE: bool = os.getenv("VULN_MODE", "false").lower() == "true"

    DB_HOST: str = os.getenv("DB_HOST", "localhost")
    DB_PORT: str = os.getenv("DB_PORT", "5432")
    DB_NAME: str = os.getenv("DB_NAME", "aegis_vault")
    DB_USER: str = os.getenv("DB_USER", "aegis_admin")
    DB_PASS: str = os.getenv("DB_PASS", "LocalDevPass123!")

    AWS_REGION: str = os.getenv("AWS_REGION", "us-east-2")
    S3_ENDPOINT: str = os.getenv("S3_ENDPOINT", "http://localstack:4566")
    S3_BUCKET: str = os.getenv("S3_BUCKET", "aegis-pii-documents")
    S3_ACCESS_KEY: str = os.getenv("S3_ACCESS_KEY", "test")
    S3_SECRET_KEY: str = os.getenv("S3_SECRET_KEY", "test")

    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "change-this-in-prod-super-secret-key")
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = int(os.getenv("JWT_EXPIRE_MINUTES", "30"))


settings = Settings()