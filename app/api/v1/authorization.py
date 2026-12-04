from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.api.dependencies import (
    AuthContext,
    get_current_auth_context,
    require_permission,
)
from app.domains.authorization.models import (
    Permission,
    Role,
    role_permissions,
    user_roles,
)
from app.domains.authorization.schemas import (
    PermissionRead,
    RolePermissionsUpdate,
    RoleRead,
    UserRolesUpdate,
)
from app.domains.security_audit.service import record_audit_event
from app.domains.users.models import User
from app.infrastructure.database.session import get_db

router = APIRouter(
    prefix="/permissions",
    tags=["permissions"],
    dependencies=[Depends(require_permission("permissions.manage"))],
)


@router.get("", response_model=list[PermissionRead])
def list_permissions(db: Session = Depends(get_db)) -> list[Permission]:
    return db.query(Permission).order_by(Permission.name).all()


@router.get("/roles", response_model=list[RoleRead])
def list_roles(db: Session = Depends(get_db)) -> list[RoleRead]:
    roles = db.query(Role).order_by(Role.name).all()
    result = []
    for role in roles:
        permission_names = (
            db.query(Permission.name)
            .join(
                role_permissions,
                role_permissions.c.permission_id == Permission.id,
            )
            .filter(role_permissions.c.role_id == role.id)
            .order_by(Permission.name)
            .all()
        )
        result.append(
            RoleRead(
                name=role.name,
                description=role.description,
                permissions=[permission_name for (permission_name,) in permission_names],
            )
        )
    return result


@router.put("/roles/{role_name}/permissions", response_model=RoleRead)
def update_role_permissions(
    role_name: str,
    update_data: RolePermissionsUpdate,
    request: Request,
    context: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> RoleRead:
    role = db.query(Role).filter_by(name=role_name).one_or_none()
    if role is None:
        raise HTTPException(status_code=404, detail="Role not found")

    permissions = (
        db.query(Permission)
        .filter(Permission.name.in_(set(update_data.permissions)))
        .all()
    )
    if len(permissions) != len(set(update_data.permissions)):
        raise HTTPException(status_code=422, detail="Unknown permission")
    names = {permission.name for permission in permissions}

    if role.name == "admin" and "permissions.manage" not in names:
        raise HTTPException(
            status_code=422,
            detail="The admin role must retain permissions.manage",
        )
    if role.name != "admin" and "permissions.manage" in names:
        raise HTTPException(
            status_code=422,
            detail="permissions.manage can only be assigned to the admin role",
        )

    db.execute(delete(role_permissions).where(role_permissions.c.role_id == role.id))
    for permission in permissions:
        db.execute(
            role_permissions.insert().values(
                role_id=role.id,
                permission_id=permission.id,
            )
        )
    db.commit()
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
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    role_names = set(update_data.roles)
    roles = db.query(Role).filter(Role.name.in_(role_names)).all()
    if len(roles) != len(role_names):
        raise HTTPException(status_code=422, detail="Unknown role")

    manage_permission = (
        db.query(Permission.id)
        .filter(Permission.name == "permissions.manage")
        .scalar_subquery()
    )
    user_has_admin_access = (
        db.query(user_roles.c.user_id)
        .join(role_permissions, role_permissions.c.role_id == user_roles.c.role_id)
        .filter(
            user_roles.c.user_id == user.id,
            role_permissions.c.permission_id == manage_permission,
        )
        .first()
        is not None
    )
    selected_role_ids = [role.id for role in roles]
    new_has_admin_access = (
        db.query(role_permissions.c.role_id)
        .filter(
            role_permissions.c.role_id.in_(selected_role_ids),
            role_permissions.c.permission_id == manage_permission,
        )
        .first()
        is not None
    )
    if user_has_admin_access and not new_has_admin_access:
        other_admin = (
            db.query(user_roles.c.user_id)
            .join(User, User.id == user_roles.c.user_id)
            .join(role_permissions, role_permissions.c.role_id == user_roles.c.role_id)
            .filter(
                User.is_active.is_(True),
                user_roles.c.user_id != user.id,
                role_permissions.c.permission_id == manage_permission,
            )
            .first()
        )
        if other_admin is None:
            raise HTTPException(
                status_code=409,
                detail="Cannot remove the last active administrator",
            )

    db.execute(delete(user_roles).where(user_roles.c.user_id == user.id))
    for role in roles:
        db.execute(user_roles.insert().values(user_id=user.id, role_id=role.id))
    db.commit()
    record_audit_event(
        db,
        request,
        "authorization.user_roles.updated",
        "success",
        user_id=context.user.id,
        details={
            "target_user_id": user.id,
            "roles": sorted(role_names),
        },
    )
    return sorted(role_names)
