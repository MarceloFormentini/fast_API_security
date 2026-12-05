import pytest
from pydantic import ValidationError

from app.domains.authentication.schemas import (
    MFAEnableRequest,
    MFADisableRequest,
    Token,
    UserCreate,
    UserRead,
)


def test_user_create_normalizes_valid_usernames():
    user = UserCreate(username=" My.User_1 ", email="valid@example.com", password="long-enough-password")
    assert user.username == "my.user_1"
    assert user.email == "valid@example.com"


@pytest.mark.parametrize(
    "username",
    ["ab", "a user", "bad/name", "a" * 51, "ümlaut"],
)
def test_user_create_rejects_invalid_usernames(username):
    with pytest.raises(ValidationError):
        UserCreate(username=username, email="valid@example.com", password="long-enough-password")


def test_user_create_rejects_extra_fields_and_password_over_128_characters():
    with pytest.raises(ValidationError):
        UserCreate(
            username="valid_user", email="valid@example.com",
            password="x" * 129,
        )
    with pytest.raises(ValidationError):
        UserCreate(
            username="valid_user", email="valid@example.com",
            password="long-enough-password",
            is_admin=True,
        )


def test_user_read_supports_orm_attributes_without_hash():
    class UserRecord:
        id = 7
        username = "reader"
        email = "reader@example.com"
        email_verified = True
        hashed_password = "must-not-be-serialized"

    response = UserRead.model_validate(UserRecord())
    assert response.model_dump() == {
        "id": 7,
        "username": "reader",
        "email": "reader@example.com",
        "email_verified": True,
    }


@pytest.mark.parametrize(
    "email",
    ["not-an-email", "reader@", "@example.com", "reader@example..com"],
)
def test_user_create_rejects_invalid_email(email):
    with pytest.raises(ValidationError):
        UserCreate(
            username="valid_user",
            email=email,
            password="a-strong-test-password",
        )


def test_user_create_requires_email_and_rejects_extra_fields():
    with pytest.raises(ValidationError):
        UserCreate(username="valid_user", password="a-strong-test-password")
    with pytest.raises(ValidationError):
        UserCreate(
            username="valid_user",
            email="valid@example.com",
            password="a-strong-test-password",
            extra="not-allowed",
        )


def test_token_defaults_to_bearer():
    token = Token(
        access_token="signed-token",
        refresh_token="opaque-refresh-token-value-123456",
        expires_in=900,
    )
    assert token.token_type == "bearer"


def test_mfa_requests_validate_code_shape_and_reject_extra_fields():
    assert MFAEnableRequest(code="123456").code == "123456"
    assert MFADisableRequest(
        password="a-strong-test-password",
        code="ABCD-EF01-2345-6789-ABCD",
    ).code

    with pytest.raises(ValidationError):
        MFAEnableRequest(code="12345")
    with pytest.raises(ValidationError):
        MFADisableRequest(
            password="a-strong-test-password",
            code="123456",
            unexpected=True,
        )
