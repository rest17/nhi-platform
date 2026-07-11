"""NHI Platform — FastAPI app with stdlib sqlite3 storage.

- users(id, email, pw_hash, api_key_hash, created_at)
- agents(client_id, owner_id, name, scopes, secret_hash, created_at, token_count)
- ECDSA P-256 issuer key generated on first startup, persisted to issuer_key.pem (0600).
- All secrets hashed with PBKDF2-HMAC-SHA256 + per-secret random salt. No plaintext at rest.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import stat
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, EmailStr, Field

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "nhi.db"
ISSUER_KEY_PATH = BASE_DIR / "issuer_key.pem"

PBKDF2_ITERATIONS = 600_000
PBKDF2_SALT_BYTES = 16
PBKDF2_DKLEN = 32

TOKEN_TTL_SECONDS = 300
TOKEN_AUDIENCE = "nhi-task-api"
TOKEN_ISSUER = "nhi-platform"

# ---------------------------------------------------------------------------
# Secret hashing (PBKDF2-HMAC-SHA256, per-secret salt)
# ---------------------------------------------------------------------------

def hash_secret(secret: str, *, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hash a secret; returns 'pbkdf2_sha256$<iters>$<salt_b64>$<dk_b64>'."""
    salt = os.urandom(PBKDF2_SALT_BYTES)
    dk = hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), salt, iterations, dklen=PBKDF2_DKLEN
    )
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def verify_secret(secret: str, stored: str) -> bool:
    """Constant-time verification of a secret against a stored hash string."""
    try:
        algo, iters_s, salt_b64, dk_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iters_s)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
    except (ValueError, TypeError):
        return False
    candidate = hashlib.pbkdf2_hmac(
        "sha256", secret.encode("utf-8"), salt, iterations, dklen=len(expected)
    )
    return hmac.compare_digest(candidate, expected)


def hash_api_key(api_key: str) -> str:
    """Deterministic digest for API keys (high-entropy tokens): 'sha256$<hex>'."""
    return "sha256$" + hashlib.sha256(api_key.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Issuer key management (ECDSA P-256)
# ---------------------------------------------------------------------------

def load_or_create_issuer_key(path: Optional[Path] = None) -> ec.EllipticCurvePrivateKey:
    """Load the ECDSA P-256 issuer key from PEM, or generate + persist (0600)."""
    path = path or ISSUER_KEY_PATH
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise RuntimeError(f"{path} is not an ECDSA P-256 private key")
        return key

    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    # Create with 0600 perms atomically: open with restrictive mode, then write.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return key


def _pub_xy(key: ec.EllipticCurvePrivateKey) -> tuple[str, str]:
    """Base64url-unpadded x/y coordinates (32-byte big-endian) of the public key."""
    nums = key.public_key().public_numbers()

    def enc(n: int) -> str:
        return base64.urlsafe_b64encode(n.to_bytes(32, "big")).rstrip(b"=").decode()

    return enc(nums.x), enc(nums.y)


def jwk_kid(key: ec.EllipticCurvePrivateKey) -> str:
    """RFC 7638 JWK thumbprint (SHA-256, base64url, no padding)."""
    x, y = _pub_xy(key)
    canonical = json.dumps(
        {"crv": "P-256", "kty": "EC", "x": x, "y": y},
        separators=(",", ":"), sort_keys=True,
    )
    digest = hashlib.sha256(canonical.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id           TEXT PRIMARY KEY,
    email        TEXT NOT NULL UNIQUE,
    pw_hash      TEXT NOT NULL,
    api_key_hash TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    client_id    TEXT PRIMARY KEY,
    owner_id     TEXT NOT NULL REFERENCES users(id),
    name         TEXT NOT NULL,
    scopes       TEXT NOT NULL DEFAULT '',
    secret_hash  TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    token_count  INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_agents_owner ON agents(owner_id);

CREATE TABLE IF NOT EXISTS tasks (
    id           TEXT PRIMARY KEY,
    title        TEXT NOT NULL,
    payload      TEXT NOT NULL DEFAULT '{}',
    status       TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','done')),
    created_at   INTEGER NOT NULL,
    completed_by TEXT,
    completed_at INTEGER
);
"""


def init_db(path: Optional[Path] = None) -> None:
    with sqlite3.connect(path or DB_PATH) as conn:
        conn.executescript(SCHEMA)


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    app.state.issuer_key = load_or_create_issuer_key()
    app.state.jwk_kid = jwk_kid(app.state.issuer_key)
    yield


app = FastAPI(title="NHI Platform", lifespan=lifespan)


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)


class UserOut(BaseModel):
    id: str
    email: str
    created_at: int
    api_key: str  # returned once at creation; only its hash is stored


class RegisterOut(BaseModel):
    id: str
    email: str
    created_at: int
    api_key: str  # returned once; only sha256 digest stored


class TokenRequest(BaseModel):
    client_id: str
    client_secret: str
    scope: Optional[str] = None  # space-delimited; must be subset of granted


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    scope: str


class TaskCreate(BaseModel):
    title: str = Field(min_length=1, max_length=256)
    payload: dict = Field(default_factory=dict)


class TaskOut(BaseModel):
    id: str
    title: str
    payload: dict
    status: str
    created_at: int
    completed_by: Optional[str] = None
    completed_at: Optional[int] = None


class AgentCreate(BaseModel):
    owner_id: str
    name: str = Field(min_length=1, max_length=128)
    scopes: list[str] = Field(default_factory=list)


class AgentOut(BaseModel):
    client_id: str
    owner_id: str
    name: str
    scopes: list[str]
    created_at: int
    token_count: int
    client_secret: Optional[str] = None  # returned once at creation


@app.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserCreate):
    user_id = str(uuid.uuid4())
    api_key = "nhi_" + secrets.token_urlsafe(32)
    now = int(time.time())
    with get_db() as db:
        try:
            db.execute(
                "INSERT INTO users (id, email, pw_hash, api_key_hash, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (user_id, body.email.lower(), hash_secret(body.password),
                 hash_secret(api_key), now),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="email already registered")
    return UserOut(id=user_id, email=body.email.lower(), created_at=now, api_key=api_key)


@app.post("/register", response_model=RegisterOut, status_code=201)
def register(body: UserCreate):
    user_id = str(uuid.uuid4())
    api_key = "nhi_user_" + secrets.token_urlsafe(32)
    now = int(time.time())
    with get_db() as db:
        try:
            db.execute(
                "INSERT INTO users (id, email, pw_hash, api_key_hash, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (user_id, body.email.lower(), hash_secret(body.password),
                 hash_api_key(api_key), now),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="email already registered")
    return RegisterOut(id=user_id, email=body.email.lower(), created_at=now, api_key=api_key)


def require_user(x_api_key: str = Header(..., alias="X-API-Key")) -> sqlite3.Row:
    """Resolve the current user from the X-API-Key header; 401 on failure."""
    with get_db() as db:
        row = db.execute(
            "SELECT id, email, created_at FROM users WHERE api_key_hash = ?",
            (hash_api_key(x_api_key),),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="invalid API key")
    return row


def require_agent(authorization: str = Header(..., alias="Authorization")) -> dict:
    """Verify an ES256 Bearer JWT (pinned alg/aud/iss); return its claims."""
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="missing bearer token")
    try:
        return jwt.decode(
            token, app.state.issuer_key.public_key(),
            algorithms=["ES256"], audience=TOKEN_AUDIENCE, issuer=TOKEN_ISSUER,
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="token expired, request a new one")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="invalid token")


def require_scope(scope: str):
    """Dependency factory: agent claims must include `scope`."""
    def checker(claims: dict = Depends(require_agent)) -> dict:
        if scope not in claims.get("scope", "").split():
            raise HTTPException(status_code=403, detail=f"missing required scope: {scope}")
        return claims
    return checker


@app.get("/users/{user_id}", response_model=UserOut, response_model_exclude={"api_key"})
def get_user(user_id: str):
    with get_db() as db:
        row = db.execute(
            "SELECT id, email, created_at FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="user not found")
    return UserOut(id=row["id"], email=row["email"], created_at=row["created_at"], api_key="")


@app.post("/agents", response_model=AgentOut, status_code=201)
def create_agent(body: AgentCreate):
    client_id = "agent_" + secrets.token_hex(8)
    client_secret = secrets.token_urlsafe(32)
    now = int(time.time())
    scopes_text = " ".join(body.scopes)
    with get_db() as db:
        owner = db.execute("SELECT id FROM users WHERE id = ?", (body.owner_id,)).fetchone()
        if owner is None:
            raise HTTPException(status_code=404, detail="owner not found")
        db.execute(
            "INSERT INTO agents (client_id, owner_id, name, scopes, secret_hash, "
            "created_at, token_count) VALUES (?, ?, ?, ?, ?, ?, 0)",
            (client_id, body.owner_id, body.name, scopes_text,
             hash_secret(client_secret), now),
        )
    return AgentOut(
        client_id=client_id, owner_id=body.owner_id, name=body.name,
        scopes=body.scopes, created_at=now, token_count=0,
        client_secret=client_secret,
    )


@app.get("/agents/{client_id}", response_model=AgentOut, response_model_exclude_none=True)
def get_agent(client_id: str):
    with get_db() as db:
        row = db.execute(
            "SELECT client_id, owner_id, name, scopes, created_at, token_count "
            "FROM agents WHERE client_id = ?", (client_id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="agent not found")
    return AgentOut(
        client_id=row["client_id"], owner_id=row["owner_id"], name=row["name"],
        scopes=row["scopes"].split() if row["scopes"] else [],
        created_at=row["created_at"], token_count=row["token_count"],
    )


@app.post("/token", response_model=TokenOut)
def issue_token(body: TokenRequest):
    with get_db() as db:
        row = db.execute(
            "SELECT client_id, name, scopes, secret_hash FROM agents WHERE client_id = ?",
            (body.client_id,),
        ).fetchone()
        if row is None or not verify_secret(body.client_secret, row["secret_hash"]):
            raise HTTPException(status_code=401, detail="invalid client credentials")

        granted = set(row["scopes"].split())
        if body.scope is not None:
            requested = set(body.scope.split())
            if not requested <= granted:
                raise HTTPException(status_code=403, detail="scope escalation denied")
            effective = sorted(requested)
        else:
            effective = sorted(granted)

        db.execute(
            "UPDATE agents SET token_count = token_count + 1 WHERE client_id = ?",
            (body.client_id,),
        )

    now = int(time.time())
    claims = {
        "iss": TOKEN_ISSUER,
        "sub": row["client_id"],
        "aud": TOKEN_AUDIENCE,
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
        "jti": str(uuid.uuid4()),
        "scope": " ".join(effective),
        "agent_name": row["name"],
        "identity_type": "non-human",
    }
    pem = app.state.issuer_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    token = jwt.encode(claims, pem, algorithm="ES256",
                       headers={"kid": app.state.jwk_kid})
    return TokenOut(access_token=token, expires_in=TOKEN_TTL_SECONDS,
                    scope=" ".join(effective))


@app.get("/.well-known/jwks.json")
def jwks():
    x, y = _pub_xy(app.state.issuer_key)
    return {"keys": [{
        "kty": "EC", "crv": "P-256", "x": x, "y": y,
        "use": "sig", "alg": "ES256", "kid": app.state.jwk_kid,
    }]}


def _task_out(row: sqlite3.Row) -> TaskOut:
    return TaskOut(
        id=row["id"], title=row["title"], payload=json.loads(row["payload"]),
        status=row["status"], created_at=row["created_at"],
        completed_by=row["completed_by"], completed_at=row["completed_at"],
    )


@app.get("/tasks", response_model=list[TaskOut])
def list_tasks(claims: dict = Depends(require_scope("read:tasks"))):
    with get_db() as db:
        rows = db.execute("SELECT * FROM tasks ORDER BY created_at").fetchall()
    return [_task_out(r) for r in rows]


@app.post("/tasks", response_model=TaskOut, status_code=201)
def create_task(body: TaskCreate, claims: dict = Depends(require_scope("write:tasks"))):
    task_id = "task_" + secrets.token_hex(8)
    now = int(time.time())
    with get_db() as db:
        db.execute(
            "INSERT INTO tasks (id, title, payload, status, created_at) "
            "VALUES (?, ?, ?, 'open', ?)",
            (task_id, body.title, json.dumps(body.payload), now),
        )
    return TaskOut(id=task_id, title=body.title, payload=body.payload,
                   status="open", created_at=now)


@app.post("/tasks/{task_id}/complete", response_model=TaskOut)
def complete_task(task_id: str, claims: dict = Depends(require_scope("write:tasks"))):
    now = int(time.time())
    with get_db() as db:
        row = db.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="task not found")
        if row["status"] == "done":
            raise HTTPException(status_code=409, detail="task already completed")
        db.execute(
            "UPDATE tasks SET status = 'done', completed_by = ?, completed_at = ? "
            "WHERE id = ?",
            (claims["sub"], now, task_id),
        )
        row = db.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    return _task_out(row)


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(BASE_DIR / "static" / "index.html")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8100)
