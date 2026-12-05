import pytest

from app.core.config import settings
from tests.helpers import register_user


@pytest.fixture()
def admin_auth_headers(client):
    registration = register_user(client, "test_admin")
    assert registration.status_code == 201

    previous_admin_username = settings.ADMIN_USERNAME
    settings.ADMIN_USERNAME = "test_admin"
    try:
        login = client.post(
            "/login",
            data={
                "username": "test_admin",
                "password": "a-strong-test-password",
            },
        )
        assert login.status_code == 200
        return {"Authorization": f"Bearer {login.json()['access_token']}"}
    finally:
        settings.ADMIN_USERNAME = previous_admin_username
