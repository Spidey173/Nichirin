"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Literal
from urllib.parse import urlparse

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_DEV_JWT_SECRET = "dev-insecure-secret-change-in-production"


class Settings(BaseSettings):
    """Centralized settings for Nichirin AI (PostgreSQL-only)."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    APP_NAME: str = "Nichirin AI"
    APP_VERSION: str = "1.0.0"
    APP_ENV: Literal["development", "test", "production"] = "development"

    DATABASE_URL: str = Field(
        default="postgresql+psycopg2://nichirin:nichirin_dev@127.0.0.1:5433/nichirin"
    )
    JWT_SECRET_KEY: str = Field(default=_DEV_JWT_SECRET, min_length=16)
    JWT_EXPIRE_MINUTES: int = Field(default=1440, ge=5, le=10080)

    MAX_REQUEST_BODY_BYTES: int = Field(default=1_048_576, ge=65_536, le=20_971_520)
    AUTH_RATE_LIMIT_MAX_ATTEMPTS: int = Field(default=20, ge=5, le=200)
    AUTH_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, ge=10, le=3600)

    CORS_ALLOWED_ORIGINS: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ]
    )

    GITHUB_TOKEN: str | None = None
    GITHUB_CLIENT_ID: str | None = None
    GITHUB_CLIENT_SECRET: str | None = None
    GITHUB_WEBHOOK_SECRET: str | None = None
    GITHUB_API_BASE_URL: str = "https://api.github.com"
    FRONTEND_URL: str = "http://localhost:3000"

    OLLAMA_BASE_URL: str = "http://127.0.0.1:11434"
    OLLAMA_MODEL: str = "qwen2.5-coder:7b"
    OLLAMA_TIMEOUT_SECONDS: float = Field(default=45.0, gt=1.0, le=300.0)

    @field_validator("GITHUB_TOKEN", "GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "GITHUB_WEBHOOK_SECRET", mode="before")
    @classmethod
    def blank_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("DATABASE_URL")
    @classmethod
    def validate_postgres_only(cls, value: str) -> str:
        parsed = urlparse(value.strip())
        if not parsed.scheme.startswith("postgresql"):
            raise ValueError("DATABASE_URL must be a PostgreSQL URL (postgresql+psycopg2://...).")
        return value.strip()

    @field_validator("CORS_ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_cors(cls, value: object) -> list[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        if isinstance(value, (list, tuple)):
            return [str(origin).strip() for origin in value if str(origin).strip()]
        raise ValueError("CORS_ALLOWED_ORIGINS must be a comma-separated string or list.")

    @model_validator(mode="after")
    def enforce_production_hardening(self) -> Settings:
        """Fail fast in production if insecure development defaults or wildcard CORS are still active."""
        if self.APP_ENV == "production":
            if self.JWT_SECRET_KEY == _DEV_JWT_SECRET or len(self.JWT_SECRET_KEY) < 32:
                raise ValueError(
                    "In production, JWT_SECRET_KEY must be a unique secret of at least 32 characters."
                )
            if "nichirin_dev" in self.DATABASE_URL:
                raise ValueError(
                    "In production, DATABASE_URL must not use the default development password."
                )
            if "*" in self.CORS_ALLOWED_ORIGINS:
                raise ValueError("In production, CORS_ALLOWED_ORIGINS must not contain '*'.")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
