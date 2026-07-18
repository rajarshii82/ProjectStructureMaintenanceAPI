import json
import logging
import os
from contextlib import contextmanager
from functools import lru_cache
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

import psycopg2
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwk, jwt
from jose.utils import base64url_decode
from mangum import Mangum
from psycopg2.extras import RealDictCursor
from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    field_validator,
)


LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(level=LOG_LEVEL)
logger = logging.getLogger(__name__)
logger.setLevel(LOG_LEVEL)


def get_required_env(name: str) -> str:
    value = os.getenv(name)
    if value is None or not value.strip():
        raise RuntimeError(f"{name} environment variable is required")
    return value.strip()


POSTGRES_URL = get_required_env("POSTGRES_URL")
COGNITO_REGION = get_required_env("COGNITO_REGION")
COGNITO_USER_POOL_ID = get_required_env("COGNITO_USER_POOL_ID")
COGNITO_APP_CLIENT_ID = get_required_env("COGNITO_APP_CLIENT_ID")
FRONTEND_ORIGINS = [
    "http://localhost:3000",
    "https://feature-amplify-ready.d19c918citw9a2.amplifyapp.com",
]

COGNITO_ISSUER = (
    f"https://cognito-idp.{COGNITO_REGION}.amazonaws.com/{COGNITO_USER_POOL_ID}"
)
COGNITO_JWKS_URL = f"{COGNITO_ISSUER}/.well-known/jwks.json"

security = HTTPBearer(auto_error=False)


def summarize_jwks(jwks: dict[str, Any] | None) -> dict[str, Any]:
    keys = jwks.get("keys", []) if jwks else []
    return {
        "keys_count": len(keys),
        "kids": [key.get("kid") for key in keys],
        "key_types": [key.get("kty") for key in keys],
        "key_uses": [key.get("use") for key in keys],
        "algorithms": [key.get("alg") for key in keys],
    }


def summarize_jwt_headers(token_headers: dict[str, Any] | None) -> dict[str, Any]:
    if not token_headers:
        return {}
    return {
        "kid": token_headers.get("kid"),
        "alg": token_headers.get("alg"),
        "typ": token_headers.get("typ"),
    }


def summarize_jwt_claims(claims: dict[str, Any] | None) -> dict[str, Any]:
    if not claims:
        return {}
    return {
        "iss": claims.get("iss"),
        "token_use": claims.get("token_use"),
        "aud": claims.get("aud"),
        "client_id": claims.get("client_id"),
        "sub_present": bool(claims.get("sub")),
        "email_present": bool(claims.get("email")),
        "exp": claims.get("exp"),
        "iat": claims.get("iat"),
    }


def summarize_jwt_shape(token: str | None) -> dict[str, Any]:
    if not token:
        return {"present": False}
    segments = token.split(".")
    signing_input = ".".join(segments[:2]) if len(segments) >= 2 else ""
    return {
        "present": True,
        "segments": len(segments),
        "segment_lengths": [len(segment) for segment in segments],
        "jws_signing_input_length": len(signing_input),
        "jws_signature_present": len(segments) == 3 and bool(segments[2]),
    }


def log_jwt_failure(
    message: str,
    *,
    token: str | None = None,
    token_headers: dict[str, Any] | None = None,
    claims: dict[str, Any] | None = None,
    jwks: dict[str, Any] | None = None,
    exc: Exception | None = None,
) -> None:
    details = {
        "jwt_shape": summarize_jwt_shape(token),
        "jwt_headers": summarize_jwt_headers(token_headers),
        "jwt_claims": summarize_jwt_claims(claims),
        "jwks": summarize_jwks(jwks),
        "cognito_issuer": COGNITO_ISSUER,
        "cognito_jwks_url": COGNITO_JWKS_URL,
        "cognito_app_client_id": COGNITO_APP_CLIENT_ID,
        "error_type": type(exc).__name__ if exc else None,
        "error": str(exc) if exc else None,
    }
    logger.warning(
        "%s | jws_jwt_diagnostics=%s",
        message,
        json.dumps(details, default=str),
    )


def get_bearer_token(authorization_header: str | None) -> str:
    if not authorization_header:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must be: Bearer <jwt>",
            headers={"WWW-Authenticate": "Bearer"},
        )

    scheme, _, token = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must be: Bearer <jwt>",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return token


async def jwt_validation_middleware(request: Request, call_next):
    if request.method == "OPTIONS":
        return await call_next(request)

    authorization_header = request.headers.get("authorization")
    token = None
    try:
        token = get_bearer_token(authorization_header)
        request.state.claims = validate_jwt_token(
            token
        )
    except HTTPException as exc:
        if exc.status_code == status.HTTP_401_UNAUTHORIZED:
            route_context = (
                "Project creation failed (401)"
                if request.url.path.endswith("/projects")
                else "JWT validation failed (401)"
            )
            log_jwt_failure(
                f"{route_context}: {exc.detail}",
                token=token,
                exc=exc,
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers,
        )

    return await call_next(request)


def create_app(title: str) -> FastAPI:
    fastapi_app = FastAPI(title=title)
    fastapi_app.middleware("http")(jwt_validation_middleware)

    @fastapi_app.exception_handler(HTTPException)
    async def http_exception_logger(
        request: Request,
        exc: HTTPException,
    ) -> JSONResponse:
        logger.warning(
            "Request failed (%s) | method=%s path=%s detail=%s",
            exc.status_code,
            request.method,
            request.url.path,
            exc.detail,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=exc.headers,
        )

    @fastapi_app.exception_handler(Exception)
    async def unhandled_exception_logger(
        request: Request,
        exc: Exception,
    ) -> JSONResponse:
        logger.exception(
            "Unhandled request failure | method=%s path=%s",
            request.method,
            request.url.path,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    fastapi_app.add_middleware(
        CORSMiddleware,
        allow_origins=FRONTEND_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Accept"],
    )
    return fastapi_app


app = create_app("Project Structure Maintenance API")
login_app = create_app("Login API")
project_app = create_app("Project Create API")
file_app = create_app("File Create API")


class DocumentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    fileName: str
    fileType: str | None = None
    s3Key: str
    status: str
    createdAt: str


class ProjectResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    createdAt: str
    files: list[DocumentResponse]


class LoginResponse(BaseModel):
    status: str
    userId: str
    cognitoSub: str
    email: EmailStr | None = None
    createdAt: str
    projects: list[ProjectResponse]


class CreateProjectRequest(BaseModel):
    name: str = Field(
        ...,
        min_length=1,
        max_length=255,
        validation_alias=AliasChoices("name", "projectName"),
    )

    @field_validator("name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Project name cannot be blank")
        return cleaned


class CreateProjectResponse(BaseModel):
    status: str
    project: ProjectResponse


class CreateDocumentRequest(BaseModel):
    projectName: str = Field(..., min_length=1, max_length=255)
    fileName: str = Field(..., min_length=1, max_length=255)
    fileType: str | None = Field(default=None, max_length=255)
    s3Key: str = Field(..., min_length=1, max_length=1024)
    status: str = Field(default="UPLOADED", min_length=1, max_length=64)

    @field_validator("projectName", "fileName", "s3Key", "status")
    @classmethod
    def clean_required_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Value cannot be blank")
        return cleaned

    @field_validator("fileType")
    @classmethod
    def clean_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class CreateDocumentResponse(BaseModel):
    status: str
    file: DocumentResponse


@contextmanager
def get_db_connection():
    conn = psycopg2.connect(POSTGRES_URL)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@lru_cache(maxsize=1)
def get_cognito_jwks() -> dict[str, Any]:
    try:
        with urlopen(COGNITO_JWKS_URL, timeout=10) as response:
            jwks = json.loads(response.read().decode("utf-8"))
            logger.info(
                "Fetched Cognito JWKS | jwks=%s",
                json.dumps(summarize_jwks(jwks), default=str),
            )
            return jwks
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
        log_jwt_failure(
            "Unable to fetch Cognito signing keys",
            exc=exc,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unable to fetch Cognito signing keys. Check Cognito user pool config.",
        ) from exc


def find_signing_key(key_id: str | None) -> dict[str, Any] | None:
    for key in get_cognito_jwks().get("keys", []):
        if key.get("kid") == key_id:
            return key
    return None


def get_signing_key(token: str) -> dict[str, Any]:
    try:
        token_headers = jwt.get_unverified_header(token)
    except JWTError as exc:
        log_jwt_failure(
            "Invalid JWT header",
            token=token,
            exc=exc,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid JWT header",
        ) from exc

    key_id = token_headers.get("kid")
    jwks = get_cognito_jwks()
    logger.info(
        "Looking up Cognito JWT signing key | jwt_headers=%s | jwks=%s",
        json.dumps(summarize_jwt_headers(token_headers), default=str),
        json.dumps(summarize_jwks(jwks), default=str),
    )
    signing_key = find_signing_key(key_id)
    if signing_key is not None:
        return signing_key

    get_cognito_jwks.cache_clear()
    logger.info(
        "Cognito JWT signing key not found in cached JWKS; refreshed cache | kid=%s",
        key_id,
    )
    signing_key = find_signing_key(key_id)
    if signing_key is not None:
        return signing_key

    log_jwt_failure(
        "JWT signing key not found after JWKS refresh",
        token=token,
        token_headers=token_headers,
        jwks=get_cognito_jwks(),
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="JWT signing key not found",
    )


def validate_jwt_token(token: str) -> dict[str, Any]:
    signing_key = get_signing_key(token)
    token_headers = jwt.get_unverified_header(token)
    claims: dict[str, Any] | None = None

    try:
        message, encoded_signature = token.rsplit(".", 1)
        decoded_signature = base64url_decode(encoded_signature.encode("utf-8"))
        public_key = jwk.construct(signing_key)
        claims = jwt.get_unverified_claims(token)
        if not public_key.verify(message.encode("utf-8"), decoded_signature):
            log_jwt_failure(
                "Invalid JWT signature",
                token=token,
                token_headers=token_headers,
                claims=claims,
                jwks=get_cognito_jwks(),
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid JWT signature",
            )

        if claims.get("iss") != COGNITO_ISSUER:
            log_jwt_failure(
                "Invalid JWT issuer",
                token=token,
                token_headers=token_headers,
                claims=claims,
                jwks=get_cognito_jwks(),
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid JWT issuer",
            )

        jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            issuer=COGNITO_ISSUER,
            options={"verify_aud": False},
        )
    except JWTError as exc:
        log_jwt_failure(
            "Invalid or expired JWT token",
            token=token,
            token_headers=token_headers,
            claims=claims,
            jwks=get_cognito_jwks(),
            exc=exc,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired JWT token",
        ) from exc
    except ValueError as exc:
        log_jwt_failure(
            "Malformed JWT token",
            token=token,
            token_headers=token_headers,
            claims=claims,
            jwks=get_cognito_jwks(),
            exc=exc,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed JWT token",
        ) from exc

    token_use = claims.get("token_use")
    client_claim = "aud" if token_use == "id" else "client_id"
    if claims.get(client_claim) != COGNITO_APP_CLIENT_ID:
        log_jwt_failure(
            "Invalid Cognito app client",
            token=token,
            token_headers=token_headers,
            claims=claims,
            jwks=get_cognito_jwks(),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Cognito app client",
        )

    if not claims.get("sub"):
        log_jwt_failure(
            "JWT token does not contain Cognito sub",
            token=token,
            token_headers=token_headers,
            claims=claims,
            jwks=get_cognito_jwks(),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="JWT token does not contain Cognito sub",
        )

    return claims


def verify_jwt_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
) -> dict[str, Any]:
    claims = getattr(request.state, "claims", None)
    if claims is not None:
        return claims

    if credentials is None:
        log_jwt_failure(
            "JWT dependency validation failed: missing bearer credentials",
            token=None,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must be: Bearer <jwt>",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return validate_jwt_token(credentials.credentials)


def iso_datetime(value: Any) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def ensure_project_user_id_references_cognito_sub(cursor: RealDictCursor) -> None:
    cursor.execute(
        """
        SELECT ref_col.attname AS referenced_column
        FROM pg_constraint c
        JOIN pg_class t ON t.oid = c.conrelid
        JOIN pg_attribute ref_col
            ON ref_col.attrelid = c.confrelid
            AND ref_col.attnum = c.confkey[1]
        WHERE t.relname = 'projects'
            AND c.conname = 'projects_user_id_fkey'
            AND c.contype = 'f';
        """
    )
    constraint = cursor.fetchone()
    if constraint and constraint["referenced_column"] == "cognito_sub":
        return

    cursor.execute(
        """
        ALTER TABLE projects
        DROP CONSTRAINT IF EXISTS projects_user_id_fkey;

        ALTER TABLE projects
        ALTER COLUMN user_id TYPE text
        USING user_id::text;

        UPDATE projects p
        SET user_id = u.cognito_sub
        FROM users u
        WHERE p.user_id = u.id::text;

        ALTER TABLE projects
        ADD CONSTRAINT projects_user_id_fkey
        FOREIGN KEY (user_id)
        REFERENCES users(cognito_sub);
        """
    )


def ensure_user(cursor: RealDictCursor, claims: dict[str, Any]) -> dict[str, Any]:
    cognito_sub = claims["sub"]
    email = claims.get("email")

    cursor.execute(
        """
        INSERT INTO users (cognito_sub, email)
        VALUES (%s, %s)
        ON CONFLICT (cognito_sub) DO NOTHING;
        """,
        (cognito_sub, email),
    )

    cursor.execute(
        """
        SELECT id, cognito_sub, email, created_at
        FROM users
        WHERE cognito_sub = %s;
        """,
        (cognito_sub,),
    )
    user = cursor.fetchone()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to load user",
        )

    return user


def get_existing_user(cursor: RealDictCursor, claims: dict[str, Any]) -> dict[str, Any]:
    cursor.execute(
        """
        SELECT id, cognito_sub, email, created_at
        FROM users
        WHERE cognito_sub = %s;
        """,
        (claims["sub"],),
    )
    user = cursor.fetchone()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found. Call /login before creating projects or files.",
        )

    return user


def upsert_user_and_get_projects(claims: dict[str, Any]) -> LoginResponse:
    with get_db_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:
            user = ensure_user(cursor, claims)
            ensure_project_user_id_references_cognito_sub(cursor)

            cursor.execute(
                """
                SELECT
                    p.id AS project_id,
                    p.name AS project_name,
                    p.created_at AS project_created_at,
                    d.id AS document_id,
                    d.file_name,
                    d.file_type,
                    d.s3_key,
                    d.status AS document_status,
                    d.created_at AS document_created_at
                FROM projects p
                LEFT JOIN documents d ON d.project_id = p.id
                WHERE p.user_id = %s
                ORDER BY p.created_at DESC, d.created_at DESC;
                """,
                (user["cognito_sub"],),
            )
            rows = cursor.fetchall()

    projects_by_id: dict[str, dict[str, Any]] = {}
    for row in rows:
        project_id = str(row["project_id"])
        project = projects_by_id.setdefault(
            project_id,
            {
                "id": project_id,
                "name": row["project_name"],
                "createdAt": iso_datetime(row["project_created_at"]),
                "files": [],
            },
        )

        if row["document_id"] is not None:
            project["files"].append(
                {
                    "id": str(row["document_id"]),
                    "fileName": row["file_name"],
                    "fileType": row["file_type"],
                    "s3Key": row["s3_key"],
                    "status": row["document_status"],
                    "createdAt": iso_datetime(row["document_created_at"]),
                }
            )

    return LoginResponse(
        status="ok",
        userId=str(user["id"]),
        cognitoSub=user["cognito_sub"],
        email=user["email"],
        createdAt=iso_datetime(user["created_at"]),
        projects=list(projects_by_id.values()),
    )


def create_project_for_user(
    request: CreateProjectRequest,
    claims: dict[str, Any],
) -> CreateProjectResponse:
    with get_db_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:
            ensure_project_user_id_references_cognito_sub(cursor)
            user = get_existing_user(cursor, claims)
            cursor.execute(
                """
                INSERT INTO projects (user_id, name)
                VALUES (%s, %s)
                RETURNING id, name, created_at;
                """,
                (user["cognito_sub"], request.name),
            )
            project = cursor.fetchone()

    return CreateProjectResponse(
        status="ok",
        project=ProjectResponse(
            id=str(project["id"]),
            name=project["name"],
            createdAt=iso_datetime(project["created_at"]),
            files=[],
        ),
    )


def create_document_for_project(
    request: CreateDocumentRequest,
    claims: dict[str, Any],
) -> CreateDocumentResponse:
    with get_db_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:
            ensure_project_user_id_references_cognito_sub(cursor)
            user = get_existing_user(cursor, claims)
            cursor.execute(
                """
                SELECT id
                FROM projects
                WHERE name = %s AND user_id = %s
                ORDER BY created_at DESC
                LIMIT 1;
                """,
                (request.projectName, user["cognito_sub"]),
            )
            project = cursor.fetchone()
            if project is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Project not found",
                )

            cursor.execute(
                """
                INSERT INTO documents (project_id, file_name, file_type, s3_key, status)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, file_name, file_type, s3_key, status, created_at;
                """,
                (
                    project["id"],
                    request.fileName,
                    request.fileType,
                    request.s3Key,
                    request.status,
                ),
            )
            document = cursor.fetchone()

    return CreateDocumentResponse(
        status="ok",
        file=DocumentResponse(
            id=str(document["id"]),
            fileName=document["file_name"],
            fileType=document["file_type"],
            s3Key=document["s3_key"],
            status=document["status"],
            createdAt=iso_datetime(document["created_at"]),
        ),
    )


@app.get("/health")
@login_app.get("/health")
@project_app.get("/health")
@file_app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/login", response_model=LoginResponse)
@login_app.post("/login", response_model=LoginResponse)
def login(claims: dict[str, Any] = Depends(verify_jwt_token)) -> LoginResponse:
    try:
        return upsert_user_and_get_projects(claims)
    except psycopg2.Error as exc:
        logger.exception("Login failed: database query failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database query failed: {exc}",
        ) from exc


@app.post("/projects", response_model=CreateProjectResponse)
@project_app.post("/projects", response_model=CreateProjectResponse)
def create_project(
    request: CreateProjectRequest,
    claims: dict[str, Any] = Depends(verify_jwt_token),
) -> CreateProjectResponse:
    try:
        return create_project_for_user(request, claims)
    except psycopg2.Error as exc:
        logger.exception(
            "Project creation failed: database query failed | project_name=%s",
            request.name,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database query failed: {exc}",
        ) from exc


@app.post("/files", response_model=CreateDocumentResponse)
@file_app.post("/files", response_model=CreateDocumentResponse)
def create_document(
    request: CreateDocumentRequest,
    claims: dict[str, Any] = Depends(verify_jwt_token),
) -> CreateDocumentResponse:
    try:
        return create_document_for_project(request, claims)
    except psycopg2.Error as exc:
        logger.exception(
            "File creation failed: database query failed | project_name=%s file_name=%s",
            request.projectName,
            request.fileName,
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database query failed: {exc}",
        ) from exc


handler = Mangum(app)
