from app.core.config import settings
from tests.helpers import register_user


def test_team_routes_require_authentication(client):
    assert client.get("/teams").status_code == 401
    assert client.post(
        "/teams",
        json={"code": "T1", "name": "Team One"},
    ).status_code == 401


def test_create_and_list_teams(client, admin_auth_headers):
    created = client.post(
        "/teams",
        json={"code": "T1", "name": "Team One"},
        headers=admin_auth_headers,
    )
    assert created.status_code == 201
    assert created.json() == {"id": 1, "code": "T1", "name": "Team One"}

    listed = client.get("/teams", headers=admin_auth_headers)
    assert listed.status_code == 200
    assert listed.json() == [created.json()]


def test_list_teams_supports_bounded_pagination(client, admin_auth_headers):
    for code in ("T1", "T2", "T3"):
        response = client.post(
            "/teams",
            json={"code": code, "name": f"Team {code}"},
            headers=admin_auth_headers,
        )
        assert response.status_code == 201

    page = client.get(
        "/teams?limit=1&offset=1",
        headers=admin_auth_headers,
    )
    assert page.status_code == 200
    assert [team["code"] for team in page.json()] == ["T2"]
    assert client.get(
        "/teams?limit=501",
        headers=admin_auth_headers,
    ).status_code == 422


def test_duplicate_team_code_returns_conflict(client, admin_auth_headers):
    payload = {"code": "T1", "name": "Team One"}
    assert client.post(
        "/teams",
        json=payload,
        headers=admin_auth_headers,
    ).status_code == 201

    duplicate = client.post("/teams", json=payload, headers=admin_auth_headers)
    assert duplicate.status_code == 409


def test_invalid_team_payload_is_rejected(client, admin_auth_headers):
    response = client.post(
        "/teams",
        json={"code": " ", "name": ""},
        headers=admin_auth_headers,
    )
    assert response.status_code == 422


def test_standard_users_only_list_their_own_teams(
    client,
    admin_auth_headers,
):
    updated = client.put(
        "/permissions/roles/user/permissions",
        json={"permissions": ["teams.read", "teams.create"]},
        headers=admin_auth_headers,
    )
    assert updated.status_code == 200

    def register_and_login(username):
        registration = register_user(client, username)
        assert registration.status_code == 201
        login = client.post(
            "/login",
            data={"username": username, "password": "a-strong-test-password"},
        )
        assert login.status_code == 200
        return {"Authorization": f"Bearer {login.json()['access_token']}"}

    joao_headers = register_and_login("joao")
    maria_headers = register_and_login("maria")

    joao_team = client.post(
        "/teams",
        json={"code": "JOAO", "name": "Equipe do Joao"},
        headers=joao_headers,
    )
    assert joao_team.status_code == 201

    maria_team = client.post(
        "/teams",
        json={"code": "MARIA", "name": "Equipe da Maria"},
        headers=maria_headers,
    )
    assert maria_team.status_code == 201

    joao_list = client.get("/teams", headers=joao_headers)
    maria_list = client.get("/teams", headers=maria_headers)

    assert joao_list.status_code == 200
    assert joao_list.json() == [joao_team.json()]
    assert maria_list.status_code == 200
    assert maria_list.json() == [maria_team.json()]


def test_teams_read_all_permission_grants_cross_owner_listing(
    client,
    admin_auth_headers,
):
    updated = client.put(
        "/permissions/roles/user/permissions",
        json={"permissions": ["teams.read", "teams.read.all", "teams.create"]},
        headers=admin_auth_headers,
    )
    assert updated.status_code == 200

    def register_and_login(username):
        registration = register_user(client, username)
        assert registration.status_code == 201
        login = client.post(
            "/login",
            data={"username": username, "password": "a-strong-test-password"},
        )
        assert login.status_code == 200
        return {"Authorization": f"Bearer {login.json()['access_token']}"}

    first_headers = register_and_login("global_reader_one")
    second_headers = register_and_login("global_reader_two")
    first_team = client.post(
        "/teams",
        json={"code": "GLOBAL1", "name": "First Team"},
        headers=first_headers,
    )
    second_team = client.post(
        "/teams",
        json={"code": "GLOBAL2", "name": "Second Team"},
        headers=second_headers,
    )

    assert first_team.status_code == second_team.status_code == 201
    listed = client.get("/teams", headers=first_headers)

    assert listed.status_code == 200
    assert {team["code"] for team in listed.json()} == {"GLOBAL1", "GLOBAL2"}


def test_security_headers_are_present(client):
    response = client.get("/teams")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert "Content-Security-Policy" in response.headers


def test_development_docs_are_available_without_api_csp(client):
    response = client.get("/docs")

    assert response.status_code == 200
    assert "Content-Security-Policy" not in response.headers


def test_production_security_policy_disables_cors_and_sets_hsts(client, monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")

    response = client.get("/teams")

    assert "Access-Control-Allow-Origin" not in response.headers
    assert response.headers["Strict-Transport-Security"] == (
        "max-age=31536000; includeSubDomains"
    )
