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
