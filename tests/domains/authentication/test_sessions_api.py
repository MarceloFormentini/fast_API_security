from app.core.security import hash_refresh_token
from app.core.config import settings
from app.domains.authentication.models import AuthSession, RefreshToken


def _login(client, username, user_agent):
    registration = client.post(
        "/register",
        json={"username": username, "password": "a-strong-test-password"},
    )
    assert registration.status_code == 201
    response = client.post(
        "/login",
        data={"username": username, "password": "a-strong-test-password"},
        headers={"User-Agent": user_agent},
    )
    assert response.status_code == 200
    return response.json()


def test_refresh_rotates_token_and_reuse_revokes_the_session(
    client,
    db_session_factory,
):
    tokens = _login(client, "rotate_user", "Test Device")

    refreshed = client.post(
        "/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refreshed.status_code == 200
    next_tokens = refreshed.json()
    assert next_tokens["refresh_token"] != tokens["refresh_token"]

    with db_session_factory() as db:
        old_record = db.query(RefreshToken).filter(
            RefreshToken.token_hash == hash_refresh_token(tokens["refresh_token"])
        ).one()
        assert old_record.consumed_at is not None
        assert old_record.token_hash != tokens["refresh_token"]

    replay = client.post(
        "/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert replay.status_code == 401
    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {next_tokens['access_token']}"},
    ).status_code == 401

    with db_session_factory() as db:
        assert db.query(AuthSession).one().revoked_at is not None


def test_sessions_can_be_identified_and_revoked_individually(client):
    first = _login(client, "devices_user", "First Device")
    second_login = client.post(
        "/login",
        data={"username": "devices_user", "password": "a-strong-test-password"},
        headers={"User-Agent": "Second Device"},
    )
    assert second_login.status_code == 200
    second = second_login.json()

    listed = client.get(
        "/sessions",
        headers={"Authorization": f"Bearer {first['access_token']}"},
    )
    assert listed.status_code == 200
    sessions = listed.json()
    assert len(sessions) == 2
    assert {session["user_agent"] for session in sessions} == {
        "First Device",
        "Second Device",
    }
    current = next(session for session in sessions if session["current"])
    assert current["user_agent"] == "First Device"
    second_session = next(
        session for session in sessions if session["user_agent"] == "Second Device"
    )

    revoked = client.delete(
        f"/sessions/{second_session['id']}",
        headers={"Authorization": f"Bearer {first['access_token']}"},
    )
    assert revoked.status_code == 204
    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {second['access_token']}"},
    ).status_code == 401
    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {first['access_token']}"},
    ).status_code == 200


def test_session_list_supports_pagination(client):
    tokens = _login(client, "paged_sessions", "First Device")
    second_login = client.post(
        "/login",
        data={
            "username": "paged_sessions",
            "password": "a-strong-test-password",
        },
        headers={"User-Agent": "Second Device"},
    )
    assert second_login.status_code == 200

    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    page = client.get("/sessions?limit=1&offset=1", headers=headers)
    assert page.status_code == 200
    assert len(page.json()) == 1
    assert page.json()[0]["user_agent"] == "First Device"
    assert client.get("/sessions?limit=501", headers=headers).status_code == 422


def test_logout_current_and_logout_all_revoke_access_and_refresh(client):
    first = _login(client, "logout_user", "First Device")
    second = client.post(
        "/login",
        data={"username": "logout_user", "password": "a-strong-test-password"},
        headers={"User-Agent": "Second Device"},
    ).json()

    logout_response = client.post(
        "/logout",
        headers={"Authorization": f"Bearer {first['access_token']}"},
    )
    assert logout_response.status_code == 204
    assert client.post(
        "/refresh",
        json={"refresh_token": first["refresh_token"]},
    ).status_code == 401
    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {second['access_token']}"},
    ).status_code == 200

    logout_all = client.post(
        "/logout-all",
        headers={"Authorization": f"Bearer {second['access_token']}"},
    )
    assert logout_all.status_code == 204
    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {second['access_token']}"},
    ).status_code == 401
    assert client.post(
        "/refresh",
        json={"refresh_token": second["refresh_token"]},
    ).status_code == 401


def test_refresh_rejects_unknown_token_and_invalid_request(client):
    assert client.post(
        "/refresh",
        json={"refresh_token": "unknown-refresh-token-value-123456"},
    ).status_code == 401
    assert client.post("/refresh", json={"refresh_token": "short"}).status_code == 422


def test_refresh_is_rate_limited(client, monkeypatch):
    monkeypatch.setattr(settings, "REFRESH_RATE_LIMIT", 2)
    monkeypatch.setattr(settings, "REFRESH_RATE_WINDOW_SECONDS", 300)

    for _ in range(2):
        assert client.post(
            "/refresh",
            json={"refresh_token": "unknown-refresh-token-value-123456"},
        ).status_code == 401

    limited = client.post(
        "/refresh",
        json={"refresh_token": "unknown-refresh-token-value-123456"},
    )
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0


def test_user_cannot_revoke_another_users_session(client):
    first = _login(client, "session_owner", "Owner Device")
    second_registration = client.post(
        "/register",
        json={"username": "session_other", "password": "a-strong-test-password"},
    )
    assert second_registration.status_code == 201
    second_login = client.post(
        "/login",
        data={"username": "session_other", "password": "a-strong-test-password"},
    )
    assert second_login.status_code == 200
    second = second_login.json()
    other_sessions = client.get(
        "/sessions",
        headers={"Authorization": f"Bearer {second['access_token']}"},
    )
    assert other_sessions.status_code == 200
    other_session_id = other_sessions.json()[0]["id"]

    revoke = client.delete(
        f"/sessions/{other_session_id}",
        headers={"Authorization": f"Bearer {first['access_token']}"},
    )
    assert revoke.status_code == 204
    assert client.get(
        "/teams",
        headers={"Authorization": f"Bearer {second['access_token']}"},
    ).status_code == 200


def test_refresh_is_rate_limited(client, monkeypatch):
    monkeypatch.setattr("app.api.v1.auth.settings.REFRESH_RATE_LIMIT", 2)
    monkeypatch.setattr("app.api.v1.auth.settings.REFRESH_RATE_WINDOW_SECONDS", 300)

    for _ in range(2):
        assert client.post(
            "/refresh",
            json={"refresh_token": "unknown-refresh-token-value-123456"},
        ).status_code == 401

    limited = client.post(
        "/refresh",
        json={"refresh_token": "unknown-refresh-token-value-123456"},
    )
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0
