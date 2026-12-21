import json
import logging
import time
import uuid
from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, engine, get_db
from app.models import User
from app.schemas import TokenResponse, UserCreate, UserLogin, UserResponse
from app.security import (
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
    verify_password,
)
from app.storage import (
    generate_secure_download_url,
    list_vault_documents,
    upload_pii_document,
)

# Structured JSON logger for SOC / CloudWatch Logs ingestion
logger = logging.getLogger("aegis.soc")
logger.setLevel(logging.INFO)
if not logger.handlers:
    logger.addHandler(logging.StreamHandler())

# Create PostgreSQL tables automatically on startup
Base.metadata.create_all(bind=engine)

app = FastAPI(title=settings.APP_NAME, version="1.0.0")


@app.middleware("http")
async def soc_telemetry_middleware(request: Request, call_next):
    request_id = str(uuid.uuid4())
    start_time = time.time()
    response = await call_next(request)
    latency_ms = round((time.time() - start_time) * 1000, 2)

    telemetry_event = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "request_id": request_id,
        "event_type": "http_access",
        "source_ip": request.client.host if request.client else "unknown",
        "method": request.method,
        "path": request.url.path,
        "status_code": response.status_code,
        "latency_ms": latency_ms,
        "user_agent": request.headers.get("user-agent", "unknown"),
        "vuln_mode": settings.VULN_MODE,
    }
    logger.info(json.dumps(telemetry_event))
    response.headers["X-Request-ID"] = request_id
    return response


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "s3_bucket": settings.S3_BUCKET,
        "vuln_mode": settings.VULN_MODE,
    }


@app.post("/api/v1/auth/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(user_in: UserCreate, db: Session = Depends(get_db)):
    existing = db.query(User).filter(
        (User.username == user_in.username) | (User.email == user_in.email)
    ).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username or email already registered",
        )

    new_user = User(
        username=user_in.username,
        email=user_in.email,
        hashed_password=hash_password(user_in.password),
        role=user_in.role,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@app.post("/api/v1/auth/login", response_model=TokenResponse)
def login_user(credentials: UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == credentials.username).first()
    if not user or not verify_password(credentials.password, user.hashed_password):
        logger.warning(json.dumps({
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event_type": "auth_failure",
            "username_attempted": credentials.username,
        }))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token = create_access_token(username=user.username, role=user.role)
    return TokenResponse(access_token=token, role=user.role)


@app.get("/api/v1/auth/me", response_model=UserResponse)
def read_current_user(current_user: User = Depends(get_current_user)):
    return current_user


@app.get("/api/v1/admin/rbac-test")
def test_rbac_guard(current_user: User = Depends(require_roles(["admin", "auditor"]))):
    return {
        "message": f"Access granted to {current_user.username}",
        "role": current_user.role,
    }


@app.post("/api/v1/vault/upload", status_code=status.HTTP_201_CREATED)
async def upload_document_to_vault(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
):
    file_bytes = await file.read()
    safe_filename = f"{uuid.uuid4()}_{file.filename}"
    object_key = f"users/{current_user.username}/{safe_filename}"

    result = upload_pii_document(
        file_bytes=file_bytes,
        object_key=object_key,
        content_type=file.content_type,
    )

    logger.info(json.dumps({
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event_type": "pii_document_uploaded",
        "username": current_user.username,
        "bucket": result["bucket"],
        "object_key": object_key,
        "size_bytes": len(file_bytes),
    }))
    return result


@app.get("/api/v1/vault/files")
def list_my_vault_documents(current_user: User = Depends(get_current_user)):
    prefix = f"users/{current_user.username}/"
    files = list_vault_documents(prefix=prefix)
    return {"owner": current_user.username, "count": len(files), "files": files}


@app.get("/api/v1/vault/download/{object_key:path}")
def get_document_download_link(
    object_key: str,
    current_user: User = Depends(get_current_user),
):
    expected_prefix = f"users/{current_user.username}/"
    if not object_key.startswith(expected_prefix) and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: object belongs to another user",
        )

    url = generate_secure_download_url(object_key=object_key, expires_in=300)
    return {"object_key": object_key, "expires_in_seconds": 300, "presigned_url": url}