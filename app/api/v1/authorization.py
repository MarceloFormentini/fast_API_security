from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.dependencies import (
    AuthContext,
    get_current_auth_context,
    require_permission,
)
from app.domains.authorization.models import (
    Permission,
)
from app.domains.authorization.schemas import (
    PermissionRead,
    RolePermissionsUpdate,
    RoleRead,
    UserRolesUpdate,
)
from app.domains.authorization.service import (
    list_permissions as get_permissions,
    list_roles as get_roles,
    update_role_permissions as set_role_permissions,
    update_user_roles as set_user_roles,
)
from app.domains.security_audit.service import record_audit_event
from app.infrastructure.database.session import get_db

router = APIRouter(
    prefix="/permissions",
    tags=["permissions"],
    dependencies=[Depends(require_permission("permissions.manage"))],
)


@router.get("", response_model=list[PermissionRead])
def list_permissions(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[Permission]:
    return get_permissions(db, limit=limit, offset=offset)


@router.get("/roles", response_model=list[RoleRead])
def list_roles(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[RoleRead]:
    return [
        RoleRead(
            name=role.name,
            description=role.description,
            permissions=sorted(permission.name for permission in role.permissions),
        )
        for role in get_roles(db, limit=limit, offset=offset)
    ]


@router.put("/roles/{role_name}/permissions", response_model=RoleRead)
def update_role_permissions(
    role_name: str,
    update_data: RolePermissionsUpdate,
    request: Request,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> RoleRead:
    role = set_role_permissions(db, role_name, set(update_data.permissions))
    names = {permission.name for permission in role.permissions}
    record_audit_event(
        db,
        request,
        "authorization.role_permissions.updated",
        "success",
        user_id=context.user.id,
        details={
            "role_name": role.name,
            "permissions": sorted(names),
        },
    )
    return RoleRead(
        name=role.name,
        description=role.description,
        permissions=sorted(names),
    )


@router.put("/users/{user_id}/roles", response_model=list[str])
def update_user_roles(
    user_id: int,
    update_data: UserRolesUpdate,
    request: Request,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> list[str]:
    role_names = set(update_data.roles)
    set_user_roles(db, user_id, role_names)
    record_audit_event(
        db,
        request,
        "authorization.user_roles.updated",
        "success",
        user_id=context.user.id,
        details={
            "target_user_id": user_id,
            "roles": sorted(role_names),
        },
    )
    return sorted(role_names)
