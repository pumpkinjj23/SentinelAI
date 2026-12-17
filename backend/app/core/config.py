import os
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "SentinelAI - AI-Powered SOC Alert Triage Platform"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = os.getenv("APP_ENV", "development")

    # Database: Defaults to local SQLite for immediate execution; supports PostgreSQL
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./sentinelai.db")

    # AI Engine Settings: "mock" | "openai" | "gemini" | "ollama" | "qwen"
    AI_PROVIDER: str = os.getenv("AI_PROVIDER", "mock")
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "llama3.1")
    QWEN_API_KEY: str = os.getenv("QWEN_API_KEY", "")
    QWEN_BASE_URL: str = os.getenv("QWEN_BASE_URL", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1")
    QWEN_MODEL: str = os.getenv("QWEN_MODEL", "qwen3.6-plus")

    # Threat Intelligence Settings: "mock" | "live"
    IOC_MODE: str = os.getenv("IOC_MODE", "mock")
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")

    # Temporary Session & Zero-Trust Access Control Settings (No Login / No Registration)
    STRICT_RBAC: bool = os.getenv("STRICT_RBAC", "true").lower() in ("1", "true", "yes")
    # Legacy email-only RBAC mode must stay False in production; only enabled in unit tests covering legacy multi-member rooms
    ALLOW_LEGACY_EMAIL_RBAC: bool = os.getenv("ALLOW_LEGACY_EMAIL_RBAC", "false").lower() in ("1", "true", "yes")
    API_AUTH_TOKEN: str = os.getenv("API_AUTH_TOKEN", "")
    SESSION_TTL_MINUTES: int = int(os.getenv("SESSION_TTL_MINUTES", "480"))
    MAX_UPLOAD_BYTES: int = int(os.getenv("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024)))
    MAX_INGEST_RECORDS: int = int(os.getenv("MAX_INGEST_RECORDS", "500"))
    RATE_LIMIT_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "300"))
    ALLOWED_ORIGINS: str = os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000,http://localhost:8080,http://127.0.0.1:8080,http://localhost:5173,http://127.0.0.1:5173,http://localhost:8000,http://127.0.0.1:8000",
    )
    AUTO_SEED_DEMO: bool = os.getenv("AUTO_SEED_DEMO", "true").lower() in ("1", "true", "yes")

    # Datasets path
    DATASETS_DIR: Path = Path(__file__).resolve().parent.parent.parent.parent / "datasets"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
