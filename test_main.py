from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

def test_jwks():
    response = client.get("/.well-known/jwks.json")
    assert response.status_code == 200
    data = response.json()
    assert "keys" in data
    assert isinstance(data["keys"], list)

def test_auth():
    response = client.post("/auth")
    assert response.status_code == 200
    data = response.json()
    assert "token" in data
    assert isinstance(data["token"], str)

def test_auth_expired():
    response = client.post("/auth?expired=true")
    assert response.status_code == 200
    data = response.json()
    assert "token" in data
    assert isinstance(data["token"], str)
def test_jwks_has_keys_list():
    response = client.get("/.well-known/jwks.json")
    data = response.json()
    assert type(data["keys"]) is list

def test_auth_token_is_string():
    response = client.post("/auth")
    token = response.json()["token"]
    assert isinstance(token, str)
    assert len(token) > 20

def test_expired_auth_token_is_string():
    response = client.post("/auth?expired=true")
    token = response.json()["token"]
    assert isinstance(token, str)
    assert len(token) > 20

def test_jwks_first_key_fields():
    response = client.get("/.well-known/jwks.json")
    data = response.json()
    if len(data["keys"]) > 0:
        key = data["keys"][0]
        assert "kid" in key
        assert "n" in key
        assert "e" in key
        assert key["kty"] == "RSA"

def test_auth_response_json():
    response = client.post("/auth")
    assert response.headers["content-type"].startswith("application/json")