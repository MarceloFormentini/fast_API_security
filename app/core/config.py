import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    SECRET_KEY: SecretStr | None = None
    PASSWORD_PEPPER: SecretStr | None = None
    JWT_KEYS: dict[str, SecretStr] = Field(default_factory=dict)
    JWT_ACTIVE_KEY_ID: str = "primary"
    JWT_ACCEPT_LEGACY_TOKENS: bool = True
    MFA_ENCRYPTION_KEY: SecretStr | None = None
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=15, gt=0, le=1440)
    REFRESH_TOKEN_EXPIRE_DAYS: int = Field(default=30, gt=0, le=30)
    SQLALCHEMY_DATABASE_URL: str = Field(
        default=(
            "postgresql+psycopg://fast_api_security:"
            "development-only-password@localhost:5432/fast_api_security"
        ),
        validation_alias=AliasChoices("SQLALCHEMY_DATABASE_URL", "DATABASE_URL"),
    )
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
    REFRESH_RATE_LIMIT: int = Field(default=30, ge=1)
    REFRESH_RATE_WINDOW_SECONDS: int = Field(default=300, ge=1)
    PASSWORD_RESET_RATE_LIMIT: int = Field(default=5, ge=1)
    PASSWORD_RESET_RATE_WINDOW_SECONDS: int = Field(default=3600, ge=1)
    EMAIL_VERIFICATION_RATE_LIMIT: int = Field(default=5, ge=1)
    EMAIL_VERIFICATION_RATE_WINDOW_SECONDS: int = Field(default=3600, ge=1)
    MFA_RATE_LIMIT: int = Field(default=10, ge=1)
    MFA_RATE_WINDOW_SECONDS: int = Field(default=300, ge=1)
    PASSWORD_RESET_TOKEN_EXPIRE_MINUTES: int = Field(default=30, gt=0, le=1440)
    EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS: int = Field(default=24, gt=0, le=168)
    SMTP_HOST: str | None = None
    SMTP_PORT: int = Field(default=587, ge=1, le=65535)
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: SecretStr | None = None
    SMTP_FROM_EMAIL: str | None = None
    SMTP_USE_SSL: bool = False
    SMTP_STARTTLS: bool = True
    SMTP_TIMEOUT_SECONDS: int = Field(default=10, gt=0, le=120)
    EMAIL_VERIFICATION_URL: str = "http://localhost:8000/email/verify"
    RATE_LIMITER_REDIS_URL: str = "redis://localhost:6379/0"
    RATE_LIMITER_KEY_PREFIX: str = "fast-api-security"
    RATE_LIMITER_MAX_KEYS: int = Field(default=10000, ge=100)

    @field_validator("RATE_LIMITER_REDIS_URL")
    @classmethod
    def validate_rate_limiter_redis_url(cls, value: str) -> str:
        url = urlsplit(value)
        if url.scheme not in {"redis", "rediss"} or not url.hostname:
            raise ValueError(
                "RATE_LIMITER_REDIS_URL must be a redis:// or rediss:// URL"
            )
        return value

    @field_validator("RATE_LIMITER_KEY_PREFIX")
    @classmethod
    def validate_rate_limiter_key_prefix(cls, value: str) -> str:
        prefix = value.strip()
        if not prefix or any(character.isspace() for character in prefix):
            raise ValueError("RATE_LIMITER_KEY_PREFIX must be non-empty without spaces")
        return prefix

    @field_validator("SQLALCHEMY_DATABASE_URL")
    @classmethod
    def require_postgresql(cls, value: str) -> str:
        url = make_url(value)
        if url.get_backend_name() != "postgresql":
            raise ValueError("SQLALCHEMY_DATABASE_URL must use PostgreSQL")
        if url.drivername != "postgresql+psycopg":
            url = url.set(drivername="postgresql+psycopg")
        return url.render_as_string(hide_password=False)

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        secret = value.get_secret_value()
        if len(secret.encode("utf-8")) < 32:
            raise ValueError("SECRET_KEY must contain at least 32 bytes")
        return value

    @field_validator("PASSWORD_PEPPER")
    @classmethod
    def validate_password_pepper(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and len(value.get_secret_value().encode("utf-8")) < 32:
            raise ValueError("PASSWORD_PEPPER must contain at least 32 bytes")
        return value

    @field_validator("MFA_ENCRYPTION_KEY")
    @classmethod
    def validate_mfa_encryption_key(
        cls,
        value: SecretStr | None,
    ) -> SecretStr | None:
        if value is not None and len(value.get_secret_value().encode("utf-8")) < 32:
            raise ValueError("MFA_ENCRYPTION_KEY must contain at least 32 bytes")
        return value

    @field_validator("JWT_ACTIVE_KEY_ID")
    @classmethod
    def validate_active_key_id(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value):
            raise ValueError(
                "JWT_ACTIVE_KEY_ID must contain 1-64 letters, digits, dots, "
                "underscores, or hyphens"
            )
        return value

    @field_validator("JWT_KEYS")
    @classmethod
    def validate_jwt_keys(cls, value: dict[str, SecretStr]) -> dict[str, SecretStr]:
        for key_id, key in value.items():
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", key_id):
                raise ValueError(f"Invalid JWT key ID: {key_id!r}")
            if len(key.get_secret_value().encode("utf-8")) < 32:
                raise ValueError(f"JWT key {key_id!r} must contain at least 32 bytes")
        return value

    @model_validator(mode="after")
    def validate_jwt_key_configuration(self) -> "Settings":
        if self.JWT_KEYS:
            if self.JWT_ACTIVE_KEY_ID not in self.JWT_KEYS:
                raise ValueError("JWT_ACTIVE_KEY_ID must exist in JWT_KEYS")
        elif self.SECRET_KEY is None:
            raise ValueError("Configure JWT_KEYS or SECRET_KEY")
        if self.is_production and self.PASSWORD_PEPPER is None:
            raise ValueError("PASSWORD_PEPPER must be configured in production")
        if (self.SMTP_USERNAME is None) != (self.SMTP_PASSWORD is None):
            raise ValueError("SMTP_USERNAME and SMTP_PASSWORD must be configured together")
        if self.SMTP_USE_SSL and self.SMTP_STARTTLS:
            raise ValueError("SMTP_USE_SSL and SMTP_STARTTLS cannot both be enabled")
        return self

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
