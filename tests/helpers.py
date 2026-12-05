from fastapi.testclient import TestClient


def register_user(
    client: TestClient,
    username: str,
    password: str = "a-strong-test-password",
    email: str | None = None,
    verify_email: bool = True,
):
    address = email or f"{username}@example.com"
    response = client.post(
        "/register",
        json={"username": username, "email": address, "password": password},
    )
    if verify_email and response.status_code == 201:
        recipient, token = client.email_outbox["verification"][-1]
        assert recipient == address.casefold()
        verified = client.get("/email/verify", params={"token": token})
        assert verified.status_code == 200
    return response
