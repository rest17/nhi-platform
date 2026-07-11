from fastapi.testclient import TestClient
import app as m

with TestClient(m.app) as c:
    print(c.get("/healthz").json())
    r = c.post("/users", json={"email": "alice@example.com", "password": "hunter22pass"})
    u = r.json(); print(r.status_code, {k: u[k] for k in ("id", "email")}, "api_key prefix:", u["api_key"][:8])
    r = c.post("/agents", json={"owner_id": u["id"], "name": "deploy-bot", "scopes": ["read:repo", "write:deploy"]})
    a = r.json(); print(r.status_code, a["client_id"], a["scopes"], "secret prefix:", a["client_secret"][:6])
    r = c.get(f"/agents/{a['client_id']}")
    print(r.status_code, "secret leaked?", "client_secret" in r.json())
    print("dup email status:", c.post("/users", json={"email": "alice@example.com", "password": "hunter22pass"}).status_code)

import sqlite3
db = sqlite3.connect(m.DB_PATH); db.row_factory = sqlite3.Row
row = db.execute("SELECT pw_hash, api_key_hash FROM users").fetchone()
print("pw_hash format:", row["pw_hash"].split("$")[0], "| iters:", row["pw_hash"].split("$")[1])
assert "hunter22pass" not in row["pw_hash"]
assert m.verify_secret("hunter22pass", row["pw_hash"]) is True
assert m.verify_secret("wrongpass", row["pw_hash"]) is False
srow = db.execute("SELECT secret_hash, token_count FROM agents").fetchone()
assert m.verify_secret(a["client_secret"], srow["secret_hash"])
print("PBKDF2 verify roundtrip OK, token_count =", srow["token_count"])

import os
st = os.stat(m.ISSUER_KEY_PATH)
print("issuer_key.pem perms:", oct(st.st_mode & 0o777))
k1 = m.load_or_create_issuer_key()
k2 = m.load_or_create_issuer_key()
from cryptography.hazmat.primitives import serialization
pub = lambda k: k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
print("key stable across loads:", pub(k1) == pub(k2), "| curve:", k1.curve.name)
print("ALL CHECKS PASSED")
