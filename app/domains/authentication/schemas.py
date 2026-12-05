import re

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        username = value.strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]{3,50}", username):
            raise ValueError("Username may contain letters, numbers, '.', '_' and '-'")
        return username.lower()

    @field_validator("email", mode="before")
    @classmethod
    def trim_email(cls, value: str) -> str:
        return value.strip() if isinstance(value, str) else value

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).casefold()


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str | None
    email_verified: bool


class Token(BaseModel):
    access_token: str
    refresh_token: str
    expires_in: int
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: str = Field(min_length=32, max_length=256)


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str | None = Field(default=None, min_length=12, max_length=128)
    old_password: str | None = Field(default=None, min_length=12, max_length=128)
    new_password: str | None = Field(default=None, min_length=12, max_length=128)
    password: str | None = Field(default=None, min_length=12, max_length=128)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=26)

    @field_validator("mfa_code")
    @classmethod
    def normalize_mfa_code(cls, value: str | None) -> str | None:
        return value.strip() if value is not None else None


class PasswordResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str | None = Field(default=None, min_length=3, max_length=50)


class EmailVerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr

    @field_validator("email", mode="before")
    @classmethod
    def trim_email(cls, value: str) -> str:
        return value.strip() if isinstance(value, str) else value


class PasswordResetConfirm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=32, max_length=256)
    new_password: str | None = Field(default=None, min_length=12, max_length=128)
    password: str | None = Field(default=None, min_length=12, max_length=128)


class PasswordResetResponse(BaseModel):
    message: str


class SessionRead(BaseModel):
    id: str
    current: bool
    created_at: str
    last_used_at: str
    expires_at: str
    client_ip: str | None
    user_agent: str | None


class MFASetupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=12, max_length=128)


class MFAEnableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(pattern=r"^\d{6}$")


class MFADisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=12, max_length=128)
    code: str = Field(min_length=6, max_length=26)


class MFASetupResponse(BaseModel):
    secret: str
    provisioning_uri: str


class MFAStatus(BaseModel):
    enabled: bool


class MFARecoveryCodes(BaseModel):
    recovery_codes: list[str]
