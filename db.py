import sqlite3
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

DB_FILE = "totally_not_my_privateKeys.db"


def get_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS keys(
        kid INTEGER PRIMARY KEY AUTOINCREMENT,
        key BLOB NOT NULL,
        exp INTEGER NOT NULL
    )
    """)

    conn.commit()
    conn.close()


def generate_private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def private_key_to_pem(private_key) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def pem_to_private_key(pem_bytes: bytes):
    return serialization.load_pem_private_key(pem_bytes, password=None)


def seed_keys_if_needed():
    now = int(time.time())
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT 1 FROM keys WHERE exp <= ? LIMIT 1", (now,))
    expired_exists = cursor.fetchone() is not None

    cursor.execute("SELECT 1 FROM keys WHERE exp > ? LIMIT 1", (now,))
    valid_exists = cursor.fetchone() is not None

    if not expired_exists:
        expired_key = generate_private_key()
        cursor.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (private_key_to_pem(expired_key), now - 3600),
        )

    if not valid_exists:
        valid_key = generate_private_key()
        cursor.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (private_key_to_pem(valid_key), now + 3600),
        )

    conn.commit()
    conn.close()


def get_signing_key(expired: bool = False):
    now = int(time.time())
    conn = get_connection()
    cursor = conn.cursor()

    if expired:
        cursor.execute(
            "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY exp DESC LIMIT 1",
            (now,),
        )
    else:
        cursor.execute(
            "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY exp ASC LIMIT 1",
            (now,),
        )

    row = cursor.fetchone()
    conn.close()

    if row is None:
        raise RuntimeError("No matching key found in database")

    return {
        "kid": row["kid"],
        "private_key": pem_to_private_key(row["key"]),
        "exp": row["exp"],
    }


def get_valid_private_keys():
    now = int(time.time())
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid ASC",
        (now,),
    )
    rows = cursor.fetchall()
    conn.close()

    return [
        {
            "kid": row["kid"],
            "private_key": pem_to_private_key(row["key"]),
            "exp": row["exp"],
        }
        for row in rows
    ]