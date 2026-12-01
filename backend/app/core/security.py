"""Password hashing (bcrypt), JWT issuance/validation and auth dependencies."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import AuditLog, RevokedToken, User

bearer = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    # bcrypt only uses the first 72 bytes; reject longer passwords at the schema level.
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(user: User) -> tuple[str, datetime]:
    s = get_settings()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=s.access_token_expire_minutes)
    payload = {"sub": str(user.id), "jti": uuid.uuid4().hex, "iat": now, "exp": exp, "type": "access"}
    return jwt.encode(payload, s.jwt_secret_key, algorithm=s.jwt_algorithm), exp


def decode_token(token: str) -> dict:
    s = get_settings()
    return jwt.decode(token, s.jwt_secret_key, algorithms=[s.jwt_algorithm],
                      options={"require": ["sub", "jti", "exp"]})


_UNAUTH = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Not authenticated or session expired",
                        headers={"WWW-Authenticate": "Bearer"})


def get_token_payload(creds: HTTPAuthorizationCredentials | None = Depends(bearer),
                      db: Session = Depends(get_db)) -> dict:
    if creds is None or creds.scheme.lower() != "bearer":
        raise _UNAUTH
    try:
        payload = decode_token(creds.credentials)
    except jwt.PyJWTError:
        raise _UNAUTH from None
    if db.scalar(select(RevokedToken.id).where(RevokedToken.jti == payload["jti"])):
        raise _UNAUTH
    return payload


def get_current_user(payload: dict = Depends(get_token_payload), db: Session = Depends(get_db)) -> User:
    user = db.get(User, int(payload["sub"]))
    if user is None or not user.is_active:
        raise _UNAUTH
    return user


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def audit(db: Session, action: str, request: Request | None = None, user_id: int | None = None,
          resource_type: str | None = None, resource_id=None, details: dict | None = None) -> None:
    db.add(AuditLog(user_id=user_id, action=action, resource_type=resource_type,
                    resource_id=None if resource_id is None else str(resource_id),
                    ip_address=client_ip(request) if request else None, details=details))
