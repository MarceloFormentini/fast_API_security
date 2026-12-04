from typing import Any, Literal

from fastapi import Request
from sqlalchemy.orm import Session

from app.domains.security_audit.models import SecurityAuditLog
from app.utils.request import get_client_ip


def record_audit_event(
    db: Session,
    request: Request,
    event_type: str,
    result: Literal["success", "failure"],
    *,
    user_id: int | None = None,
    application_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> SecurityAuditLog:
    """Persist an event with curated metadata; never pass credentials in details."""
    audit_log = SecurityAuditLog(
        user_id=user_id,
        application_id=application_id,
        event_type=event_type,
        result=result,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", "")[:512] or None,
        correlation_id=getattr(request.state, "correlation_id", None),
        details=details,
    )
    db.add(audit_log)
    db.commit()
    return audit_log
