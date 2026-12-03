from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    SECRET_KEY: SecretStr
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=15, gt=0, le=1440)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=30, gt=0, le=30)
    SQLALCHEMY_DATABASE_URL: str = "sqlite:///./test.db"
    JWT_ISSUER: str = "fast-api-security"
    JWT_AUDIENCE: str = "fast-api-security-api"
    ENVIRONMENT: Literal["development", "production", "test"] = "development"
    ALLOW_PUBLIC_REGISTRATION: bool = False
    ADMIN_USERNAME: str | None = None
    TRUSTED_PROXY_IPS: str = ""
    REGISTRATION_RATE_LIMIT: int = Field(default=5, ge=1)
    REGISTRATION_RATE_WINDOW_SECONDS: int = Field(default=3600, ge=1)
    LOGIN_RATE_LIMIT: int = Field(default=10, ge=1)
    LOGIN_RATE_WINDOW_SECONDS: int = Field(default=300, ge=1)
    PASSWORD_SPRAY_RATE_LIMIT: int = Field(default=30, ge=1)
    PASSWORD_SPRAY_WINDOW_SECONDS: int = Field(default=900, ge=1)
    RATE_LIMITER_MAX_KEYS: int = Field(default=10000, ge=100)

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, value: SecretStr) -> SecretStr:
        secret = value.get_secret_value()
        if len(secret.encode("utf-8")) < 32:
            raise ValueError("SECRET_KEY must contain at least 32 bytes")
        return value

    @field_validator("ADMIN_USERNAME")
    @classmethod
    def normalize_admin_username(cls, value: str | None) -> str | None:
        if value is None:
            return None
        username = value.strip().casefold()
        return username or None

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.casefold() == "production"


settings = Settings()
