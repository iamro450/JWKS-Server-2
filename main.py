from fastapi import FastAPI
from datetime import datetime, timezone
import jwt

from db import init_db, seed_keys_if_needed, get_signing_key, get_valid_private_keys
from jwks import rsa_private_key_to_jwk

app = FastAPI()


@app.on_event("startup")
def startup():
    init_db()
    seed_keys_if_needed()


@app.get("/.well-known/jwks.json")
def jwks():
    keys = [rsa_private_key_to_jwk(row["private_key"], str(row["kid"])) for row in get_valid_private_keys()]
    return {"keys": keys}


@app.post("/auth")
def auth(expired: bool = False):
    row = get_signing_key(expired=expired)

    payload = {
        "sub": "fakeUser",
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "exp": int(row["exp"]),
    }

    token = jwt.encode(
        payload,
        row["private_key"],
        algorithm="RS256",
        headers={"kid": str(row["kid"])},
    )

    return {"token": token}