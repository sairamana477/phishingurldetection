from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.rate_limit import limiter
from app.core.security import (
    audit,
    client_ip,
    create_access_token,
    get_current_user,
    get_token_payload,
    hash_password,
    verify_password,
)
from app.database import get_db
from app.models import RevokedToken, User, utcnow
from app.schemas import ChangePasswordRequest, LoginRequest, RegisterRequest, TokenResponse, UserOut

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    limiter.check(f"register:{client_ip(request)}", get_settings().auth_rate_limit_per_minute)
    email = body.email.lower()
    exists = db.scalar(select(User.id).where(
        or_(func.lower(User.email) == email, func.lower(User.username) == body.username.lower())))
    if exists:
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email or username already exists")
    user = User(email=email, username=body.username, full_name=body.full_name,
                hashed_password=hash_password(body.password))
    db.add(user)
    db.flush()
    audit(db, "auth.register", request, user.id, "user", user.id)
    db.commit()
    return UserOut.of(user)


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    limiter.check(f"login:{client_ip(request)}", get_settings().auth_rate_limit_per_minute)
    ident = body.username.strip().lower()
    user = db.scalar(select(User).where(or_(func.lower(User.username) == ident, func.lower(User.email) == ident)))
    if user is None or not verify_password(body.password, user.hashed_password) or not user.is_active:
        audit(db, "auth.login_failed", request, user.id if user else None, details={"identifier": ident[:64]})
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username/email or password")
    token, exp = create_access_token(user)
    user.last_login_at = utcnow()
    audit(db, "auth.login", request, user.id, "user", user.id)
    db.commit()
    return TokenResponse(access_token=token, expires_at=exp.isoformat(), user=UserOut.of(user))


@router.post("/logout")
def logout(request: Request, payload: dict = Depends(get_token_payload), db: Session = Depends(get_db)):
    exp = datetime.fromtimestamp(payload["exp"], tz=timezone.utc).replace(tzinfo=None)
    db.add(RevokedToken(jti=payload["jti"], user_id=int(payload["sub"]), expires_at=exp))
    audit(db, "auth.logout", request, int(payload["sub"]))
    db.commit()
    return {"detail": "Logged out"}


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return UserOut.of(user)


@router.post("/change-password")
def change_password(body: ChangePasswordRequest, request: Request, user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    limiter.check(f"chpw:{user.id}", 5)
    if not verify_password(body.current_password, user.hashed_password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
    user.hashed_password = hash_password(body.new_password)
    audit(db, "auth.change_password", request, user.id, "user", user.id)
    db.commit()
    return {"detail": "Password changed"}
