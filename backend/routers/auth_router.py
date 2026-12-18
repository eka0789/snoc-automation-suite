"""Authentication, CSRF cookie binding, password management, TOTP MFA, and Manager user CRUD."""

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.database import get_db
from backend.models import User
from backend.repositories.snoc_repo import SnocRepository
from backend.schemas import (
    ChangePasswordIn,
    LoginRequest,
    MfaConfirmIn,
    MfaDisableIn,
    OidcExchangeIn,
    UserCreateIn,
    UserOut,
    UserUpdateIn,
)
from backend.security import (
    generate_csrf_token,
    get_client_ip,
    get_current_user,
    login_rate_limiter,
    require_roles,
)
from backend.services.auth_service import (
    authenticate_user,
    change_user_password,
    create_operational_user,
    disable_user_mfa,
    enable_user_mfa,
    exchange_oidc_token,
    list_active_sessions,
    logout_user,
    revoke_user_sessions,
    rotate_refresh_token,
    setup_user_mfa,
    update_operational_user,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str, csrf_token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key="snoc_access_token",
        value=access_token,
        httponly=True,
        secure=settings.snoc_secure_cookies,
        samesite="lax",
        max_age=settings.snoc_access_token_minutes * 60,
        path="/",
    )
    response.set_cookie(
        key="snoc_refresh_token",
        value=refresh_token,
        httponly=True,
        secure=settings.snoc_secure_cookies,
        samesite="lax",
        max_age=settings.snoc_refresh_token_days * 86400,
        path="/api/v1/auth",
    )
    response.set_cookie(
        key="snoc_csrf_token",
        value=csrf_token,
        httponly=False,
        secure=settings.snoc_secure_cookies,
        samesite="lax",
        max_age=settings.snoc_refresh_token_days * 86400,
        path="/",
    )


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    client_ip = get_client_ip(request)
    login_rate_limiter.check(f"login:{client_ip}:{payload.email.lower()}", limit=settings.snoc_rate_limit_login_per_min)

    request_id = getattr(request.state, "request_id", "req")
    user, access_token, refresh_token = authenticate_user(
        db,
        payload.email,
        payload.password,
        request_id,
        client_ip,
        totp_code=payload.totp_code,
    )
    csrf_token = generate_csrf_token()
    _set_auth_cookies(response, access_token, refresh_token, csrf_token)
    return {
        "user": UserOut.model_validate(user),
        "access_token": access_token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
    }


@router.post("/refresh")
def refresh(request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    request_id = getattr(request.state, "request_id", "req")
    raw_refresh = request.cookies.get("snoc_refresh_token")
    user, access_token, new_refresh = rotate_refresh_token(db, raw_refresh, request_id)
    csrf_token = generate_csrf_token()
    _set_auth_cookies(response, access_token, new_refresh, csrf_token)
    return {
        "user": UserOut.model_validate(user),
        "access_token": access_token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
    }


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    request_id = getattr(request.state, "request_id", "req")
    raw_refresh = request.cookies.get("snoc_refresh_token")
    current_user = None
    try:
        current_user = get_current_user(request, db)
    except Exception:
        current_user = None
    logout_user(db, current_user, raw_refresh, request_id)
    response.delete_cookie("snoc_access_token", path="/")
    response.delete_cookie("snoc_refresh_token", path="/api/v1/auth")
    response.delete_cookie("snoc_csrf_token", path="/")
    return {"status": "logged_out"}


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)) -> User:
    return current_user


@router.post("/change-password")
def change_password(
    payload: ChangePasswordIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "req")
    change_user_password(db, current_user, payload.current_password, payload.new_password, request_id)
    return {"status": "password_changed"}


@router.post("/mfa/setup")
def mfa_setup(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "req")
    return setup_user_mfa(db, current_user, request_id)


@router.post("/mfa/enable", response_model=UserOut)
def mfa_enable(
    payload: MfaConfirmIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    request_id = getattr(request.state, "request_id", "req")
    return enable_user_mfa(db, current_user, payload.totp_code, request_id)


@router.post("/mfa/disable", response_model=UserOut)
def mfa_disable(
    payload: MfaDisableIn,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    request_id = getattr(request.state, "request_id", "req")
    return disable_user_mfa(db, current_user, payload.current_password, request_id)


@router.get("/users", response_model=list[UserOut])
def list_users(
    _manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> list[User]:
    return SnocRepository(db).list_users()


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateIn,
    request: Request,
    manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> User:
    request_id = getattr(request.state, "request_id", "req")
    return create_operational_user(db, payload, manager, request_id)


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    payload: UserUpdateIn,
    request: Request,
    manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> User:
    request_id = getattr(request.state, "request_id", "req")
    return update_operational_user(db, user_id, payload, manager, request_id)


@router.get("/sessions")
def get_active_sessions(
    _manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> list[dict]:
    return list_active_sessions(db)


@router.post("/users/{user_id}/revoke-sessions")
def revoke_sessions_for_user(
    user_id: int,
    request: Request,
    manager: User = Depends(require_roles("MANAGER")),
    db: Session = Depends(get_db),
) -> dict:
    request_id = getattr(request.state, "request_id", "req")
    return revoke_user_sessions(db, user_id, manager, request_id)


@router.post("/oidc/exchange")
def oidc_exchange(
    payload: OidcExchangeIn,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict:
    settings = get_settings()
    client_ip = get_client_ip(request)
    login_rate_limiter.check(f"oidc:{client_ip}", limit=settings.snoc_rate_limit_login_per_min)
    request_id = getattr(request.state, "request_id", "oidc")
    user, access_token, refresh_token = exchange_oidc_token(db, payload.id_token, request_id, client_ip)
    csrf_token = generate_csrf_token()
    _set_auth_cookies(response, access_token, refresh_token, csrf_token)
    return {
        "user": UserOut.model_validate(user),
        "access_token": access_token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
    }
