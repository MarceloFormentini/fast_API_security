from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request, Response
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import AuthContext, get_current_auth_context
from app.core.config import settings
from app.core.rate_limiter import (
    login_rate_limiter,
    mfa_rate_limiter,
    password_spray_rate_limiter,
    password_reset_rate_limiter,
    email_verification_rate_limiter,
    refresh_rate_limiter,
    registration_rate_limiter,
)
from app.core.security import hash_refresh_token
from app.domains.authentication.models import (
    AuthSession,
    PasswordResetToken,
    RefreshToken,
)
from app.domains.authentication.schemas import (
    MFAEnableRequest,
    MFADisableRequest,
    MFARecoveryCodes,
    MFASetupRequest,
    MFASetupResponse,
    MFAStatus,
    PasswordChangeRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    PasswordResetResponse,
    EmailVerificationRequest,
    RefreshRequest,
    SessionRead,
    Token,
    UserCreate,
    UserRead,
)
from app.domains.security_audit.service import record_audit_event
from app.domains.authentication.service import AuthService
from app.domains.users.models import User
from app.infrastructure.database.session import get_db
from app.infrastructure.notifications.email import EmailDeliveryError, SMTPEmailNotifier
from app.infrastructure.repositories.users import UserRepository
from app.utils.request import get_client_ip as _client_ip

router = APIRouter()
auth_service = AuthService(UserRepository())
email_notifier = SMTPEmailNotifier()


def _prevent_sensitive_response_caching(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _check_email_delivery() -> None:
    try:
        email_notifier.check_connection()
    except EmailDeliveryError as exc:
        raise HTTPException(
            status_code=503,
            detail="Email delivery is temporarily unavailable",
        ) from exc


def _check_mfa_rate_limit(request: Request, user_id: int) -> None:
    limit = settings.MFA_RATE_LIMIT
    window_seconds = settings.MFA_RATE_WINDOW_SECONDS
    mfa_rate_limiter.check(
        f"mfa:user:{user_id}",
        limit=limit,
        window_seconds=window_seconds,
    )
    mfa_rate_limiter.check(
        f"mfa:ip:{_client_ip(request)}",
        limit=limit,
        window_seconds=window_seconds,
    )


@router.post("/register", response_model=UserRead, status_code=201)
def register(
    user: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    if not settings.ALLOW_PUBLIC_REGISTRATION:
        raise HTTPException(status_code=403, detail="Public registration is disabled")

    registration_rate_limiter.check(
        f"register:{_client_ip(request)}",
        limit=settings.REGISTRATION_RATE_LIMIT,
        window_seconds=settings.REGISTRATION_RATE_WINDOW_SECONDS,
    )
    created_user = auth_service.register(db, user)
    if created_user.email is None:
        raise HTTPException(status_code=500, detail="Registered user email is missing")
    verification_token = auth_service.create_email_verification_token(
        db,
        created_user.id,
    )
    try:
        email_notifier.send_email_verification(
            created_user.email,
            verification_token,
        )
    except EmailDeliveryError as exc:
        raise HTTPException(
            status_code=503,
            detail="Email delivery is temporarily unavailable",
        ) from exc
    record_audit_event(
        db,
        request,
        "identity.user.created",
        "success",
        user_id=created_user.id,
    )
    return created_user


@router.get("/email/verify")
def verify_email(
    response: Response,
    token: str = Query(min_length=32, max_length=256),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    _prevent_sensitive_response_caching(response)
    response.headers["Referrer-Policy"] = "no-referrer"
    auth_service.verify_email(db, token)
    return {"message": "Email verified"}


@router.post("/email/verification/request", response_model=PasswordResetResponse)
def request_email_verification(
    credentials: EmailVerificationRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> PasswordResetResponse:
    _prevent_sensitive_response_caching(response)
    email_verification_rate_limiter.check(
        f"email-verification:ip:{_client_ip(request)}",
        limit=settings.EMAIL_VERIFICATION_RATE_LIMIT,
        window_seconds=settings.EMAIL_VERIFICATION_RATE_WINDOW_SECONDS,
    )
    verification_token = auth_service.request_email_verification(
        db,
        str(credentials.email).casefold(),
    )
    if verification_token:
        user = auth_service.repository.get_by_email(
            db,
            str(credentials.email).casefold(),
        )
        if user and user.email:
            try:
                email_notifier.send_email_verification(user.email, verification_token)
            except EmailDeliveryError as exc:
                raise HTTPException(
                    status_code=503,
                    detail="Email delivery is temporarily unavailable",
                ) from exc
        else:
            _check_email_delivery()
    else:
        _check_email_delivery()
    return PasswordResetResponse(
        message="If the account needs verification, instructions were sent",
    )


@router.post("/login", response_model=Token)
def login(
    request: Request,
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    mfa_code: str | None = Form(default=None),
    db: Session = Depends(get_db),
) -> Token:
    _prevent_sensitive_response_caching(response)
    client_ip = _client_ip(request)
    try:
        login_rate_limiter.check(
            f"login:ip:{client_ip}",
            limit=settings.LOGIN_RATE_LIMIT,
            window_seconds=settings.LOGIN_RATE_WINDOW_SECONDS,
        )
        login_rate_limiter.check(
            f"login:user:{form_data.username.strip().casefold()}",
            limit=settings.LOGIN_RATE_LIMIT,
            window_seconds=settings.LOGIN_RATE_WINDOW_SECONDS,
        )
        password_spray_rate_limiter.check(
            f"login-spray:ip:{client_ip}",
            limit=settings.PASSWORD_SPRAY_RATE_LIMIT,
            window_seconds=settings.PASSWORD_SPRAY_WINDOW_SECONDS,
        )
        access_token = auth_service.authenticate(
            db,
            form_data.username,
            form_data.password,
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
            mfa_code=mfa_code,
        )
    except HTTPException:
        db.rollback()
        failed_user = auth_service.repository.get_by_username(
            db,
            form_data.username.strip().casefold(),
        )
        record_audit_event(
            db,
            request,
            "auth.login",
            "failure",
            user_id=failed_user.id if failed_user else None,
        )
        raise

    authenticated_user = auth_service.repository.get_by_username(
        db,
        form_data.username.strip().casefold(),
    )
    record_audit_event(
        db,
        request,
        "auth.login",
        "success",
        user_id=authenticated_user.id if authenticated_user else None,
    )
    return access_token


@router.post(
    "/password/change",
    response_model=None,
    status_code=204,
)
@router.post("/change-password", response_model=None, status_code=204)
def change_password(
    credentials: PasswordChangeRequest,
    request: Request,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    current_password = credentials.current_password or credentials.old_password
    new_password = credentials.new_password or credentials.password
    if current_password is None or new_password is None:
        raise HTTPException(
            status_code=422,
            detail="Current and new passwords are required",
        )
    try:
        auth_service.change_password(
            db,
            context.user,
            current_password,
            new_password,
            credentials.mfa_code,
        )
    except HTTPException:
        db.rollback()
        record_audit_event(
            db,
            request,
            "auth.password.change",
            "failure",
            user_id=context.user.id,
        )
        raise
    record_audit_event(
        db,
        request,
        "auth.password.change",
        "success",
        user_id=context.user.id,
    )
    return Response(status_code=204)


@router.post("/password/reset/request", response_model=PasswordResetResponse)
@router.post("/forgot-password", response_model=PasswordResetResponse)
def request_password_reset(
    credentials: PasswordResetRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> PasswordResetResponse:
    _prevent_sensitive_response_caching(response)
    password_reset_rate_limiter.check(
        f"password-reset:ip:{_client_ip(request)}",
        limit=settings.PASSWORD_RESET_RATE_LIMIT,
        window_seconds=settings.PASSWORD_RESET_RATE_WINDOW_SECONDS,
    )
    if credentials.username is None:
        raise HTTPException(status_code=422, detail="Username is required")

    user = auth_service.repository.get_by_username(
        db,
        credentials.username.strip().casefold(),
    )
    reset_token = auth_service.request_password_reset(db, credentials.username)
    if reset_token and user and user.email:
        try:
            email_notifier.send_password_reset(user.email, reset_token)
        except EmailDeliveryError as exc:
            raise HTTPException(
                status_code=503,
                detail="Email delivery is temporarily unavailable",
            ) from exc
    else:
        _check_email_delivery()
    record_audit_event(
        db,
        request,
        "auth.password_reset.requested",
        "success",
        user_id=user.id if user else None,
    )
    return PasswordResetResponse(
        message="If the account exists, password reset instructions were sent",
    )


@router.post("/password/reset/confirm", response_model=None, status_code=204)
@router.post("/reset-password", response_model=None, status_code=204)
def confirm_password_reset(
    credentials: PasswordResetConfirm,
    request: Request,
    db: Session = Depends(get_db),
) -> Response:
    new_password = credentials.new_password or credentials.password
    if new_password is None:
        raise HTTPException(status_code=422, detail="New password is required")
    token_hash = hash_refresh_token(credentials.token)
    reset_user_id = (
        db.scalar(
            select(PasswordResetToken.user_id).where(
                PasswordResetToken.token_hash == token_hash
            )
        )
    )
    try:
        auth_service.confirm_password_reset(db, credentials.token, new_password)
    except HTTPException:
        db.rollback()
        record_audit_event(
            db,
            request,
            "auth.password.reset",
            "failure",
            user_id=reset_user_id,
        )
        raise
    record_audit_event(
        db,
        request,
        "auth.password.reset",
        "success",
        user_id=reset_user_id,
    )
    return Response(status_code=204)


@router.get("/mfa", response_model=MFAStatus)
def get_mfa_status(
    context: AuthContext = Depends(get_current_auth_context),
) -> MFAStatus:
    return MFAStatus(enabled=context.user.mfa_enabled)


@router.post("/mfa/setup", response_model=MFASetupResponse)
def setup_mfa(
    credentials: MFASetupRequest,
    request: Request,
    response: Response,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> MFASetupResponse:
    _prevent_sensitive_response_caching(response)
    _check_mfa_rate_limit(request, context.user.id)
    secret, provisioning_uri = auth_service.setup_mfa(
        db,
        context.user,
        credentials.password,
    )
    return MFASetupResponse(secret=secret, provisioning_uri=provisioning_uri)


@router.post("/mfa/enable", response_model=MFARecoveryCodes)
def enable_mfa(
    credentials: MFAEnableRequest,
    request: Request,
    response: Response,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> MFARecoveryCodes:
    _prevent_sensitive_response_caching(response)
    _check_mfa_rate_limit(request, context.user.id)
    try:
        recovery_codes = auth_service.enable_mfa(db, context.user, credentials.code)
    except HTTPException:
        db.rollback()
        record_audit_event(
            db,
            request,
            "auth.mfa.enable",
            "failure",
            user_id=context.user.id,
        )
        raise
    record_audit_event(
        db,
        request,
        "auth.mfa.enable",
        "success",
        user_id=context.user.id,
    )
    return MFARecoveryCodes(recovery_codes=recovery_codes)


@router.post("/mfa/disable", status_code=204)
def disable_mfa(
    credentials: MFADisableRequest,
    request: Request,
    response: Response,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    _prevent_sensitive_response_caching(response)
    _check_mfa_rate_limit(request, context.user.id)
    try:
        auth_service.disable_mfa(
            db,
            context.user,
            credentials.password,
            credentials.code,
        )
    except HTTPException:
        db.rollback()
        record_audit_event(
            db,
            request,
            "auth.mfa.disable",
            "failure",
            user_id=context.user.id,
        )
        raise
    record_audit_event(
        db,
        request,
        "auth.mfa.disable",
        "success",
        user_id=context.user.id,
    )
    return Response(status_code=204)


@router.post("/refresh", response_model=Token)
def refresh(
    credentials: RefreshRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> Token:
    _prevent_sensitive_response_caching(response)
    refresh_record = (
        db.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_refresh_token(
                    credentials.refresh_token
                )
            )
        )
    )
    refresh_session = (
        db.get(AuthSession, refresh_record.session_id)
        if refresh_record is not None
        else None
    )
    user_id = refresh_session.user_id if refresh_session is not None else None
    try:
        refresh_rate_limiter.check(
            f"refresh:ip:{_client_ip(request)}",
            limit=settings.REFRESH_RATE_LIMIT,
            window_seconds=settings.REFRESH_RATE_WINDOW_SECONDS,
        )
        refreshed_tokens = auth_service.refresh(db, credentials.refresh_token)
    except HTTPException:
        db.rollback()
        record_audit_event(
            db,
            request,
            "auth.refresh",
            "failure",
            user_id=user_id,
        )
        raise
    record_audit_event(
        db,
        request,
        "auth.refresh",
        "success",
        user_id=user_id,
    )
    return refreshed_tokens


@router.post("/logout", status_code=204)
def logout(
    request: Request,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    auth_service.revoke_session(db, context.auth_session)
    record_audit_event(
        db,
        request,
        "auth.logout",
        "success",
        user_id=context.user.id,
    )
    return Response(status_code=204)


@router.post("/logout-all", status_code=204)
def logout_all(
    request: Request,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    auth_service.revoke_all_sessions(db, context.user.id)
    record_audit_event(
        db,
        request,
        "auth.logout_all",
        "success",
        user_id=context.user.id,
    )
    return Response(status_code=204)


@router.get("/sessions", response_model=list[SessionRead])
def list_sessions(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> list[SessionRead]:
    now = datetime.now(timezone.utc)
    sessions = (
        db.scalars(
            select(AuthSession)
            .where(
                AuthSession.user_id == context.user.id,
                AuthSession.revoked_at.is_(None),
                AuthSession.expires_at > now,
            )
            .order_by(AuthSession.created_at.desc(), AuthSession.id)
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return [
        SessionRead(
            id=session.id,
            current=session.id == context.auth_session.id,
            created_at=session.created_at.isoformat(),
            last_used_at=session.last_used_at.isoformat(),
            expires_at=session.expires_at.isoformat(),
            client_ip=session.client_ip,
            user_agent=session.user_agent,
        )
        for session in sessions
    ]


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(
    session_id: str,
    request: Request,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> Response:
    auth_session = db.scalar(
        select(AuthSession).where(
            AuthSession.id == session_id,
            AuthSession.user_id == context.user.id,
        )
    )
    if auth_session is not None:
        auth_service.revoke_session(db, auth_session)
        record_audit_event(
            db,
            request,
            "auth.session.revoked",
            "success",
            user_id=context.user.id,
            details={"session_id": auth_session.id},
        )
    return Response(status_code=204)
