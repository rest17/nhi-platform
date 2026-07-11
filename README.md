# NHI Platform

A minimal Non-Human Identity (NHI) platform: register human accounts, mint agent identities,
issue short-lived ES256 JWTs, and let agents claim scoped tasks.
Built with FastAPI and stdlib sqlite3 — no ORM, no migration framework.

---

## Stack

- Python 3.11+ / FastAPI
- SQLite3 (stdlib, no ORM)
- ECDSA P-256 JWT signing (PyJWT + cryptography)
- PBKDF2-HMAC-SHA256 secret hashing (600 000 iterations)
- Single-file backend: `app.py`

---

## Quickstart

```bash
git clone <repo>
cd nhi-platform
python -m venv .venv && source .venv/bin/activate
pip install fastapi "uvicorn[standard]" pyjwt cryptography "pydantic[email]"

# (optional) seed demo tasks
.venv/bin/python seed_tasks.py

# start the server
.venv/bin/python -m uvicorn app:app --reload
```

Open http://localhost:8000 for the interactive walkthrough UI.
Swagger docs: http://localhost:8000/docs

---

## API

### User registration

```
POST /register          { email, password }  ->  { id, api_key }   # key shown once
GET  /users/{user_id}
```

### Agent lifecycle

```
POST /agents            { owner_id, name, scopes[] }  ->  { client_id, client_secret }
GET  /agents/{client_id}
```

### Token issuance (OAuth2 client-credentials style)

```
POST /token             { client_id, client_secret, scope? }
                        ->  Bearer JWT (ES256, 5-min TTL)
```

### JWKS (for external verifiers)

```
GET  /.well-known/jwks.json
```

### Tasks (JWT-gated)

```
GET  /tasks                             requires scope: read:tasks
POST /tasks             { title, payload? }     requires scope: write:tasks
POST /tasks/{id}/complete               requires scope: write:tasks
```

### Health

```
GET  /healthz           ->  { "status": "ok" }
```

---

## Scopes

| Scope | Permission |
|---|---|
| `read:tasks` | List tasks |
| `write:tasks` | Create and complete tasks |

Scopes are granted at agent creation. A token may request any subset; escalation is denied.

---

## Security notes

- Secrets hashed with PBKDF2-HMAC-SHA256 + per-secret random 16-byte salt (600 000 rounds).
- API keys use a fast SHA-256 digest (they are already high-entropy random tokens).
- `issuer_key.pem` is created on first startup with mode `0600`. Never commit it.
- JWTs are ES256, `audience=nhi-task-api`, `issuer=nhi-platform`, TTL = 300 s.
- Algorithm is pinned on decode; `alg:none` attacks are rejected.

---

## Seed tasks

```bash
.venv/bin/python seed_tasks.py           # top-up only (no duplicates)
.venv/bin/python seed_tasks.py --fresh   # also reopen completed seed tasks
```

---

## Files

```
app.py          FastAPI application (single file)
seed_tasks.py   Demo task seeder
static/         Walkthrough UI (served at /)
nhi.db          SQLite database (auto-created on first run)
issuer_key.pem  ECDSA P-256 private key (auto-created, 0600)
```
