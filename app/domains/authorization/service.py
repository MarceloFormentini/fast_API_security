from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.domains.authorization.models import (
    Permission,
    Role,
    role_permissions,
    user_roles,
)

PERMISSION_CATALOG = {
    "users.read": "View users",
    "users.create": "Create users",
    "users.update": "Update users",
    "users.delete": "Delete users",
    "teams.read": "View teams",
    "teams.read.all": "View all teams",
    "teams.create": "Create teams",
    "teams.update": "Update teams",
    "teams.delete": "Delete teams",
    "reports.read": "View reports",
    "reports.export": "Export reports",
    "permissions.manage": "Manage roles and permissions",
}

DEFAULT_ROLES = {
    "admin": "Administrator with full system access",
    "user": "Standard user with minimum access",
}


def ensure_default_authorization(db: Session) -> dict[str, Role]:
    permissions = {
        permission.name: permission
        for permission in db.scalars(
            select(Permission).where(
                Permission.name.in_(PERMISSION_CATALOG.keys())
            )
        ).all()
    }
    for name, description in PERMISSION_CATALOG.items():
        if name not in permissions:
            permission = Permission(name=name, description=description)
            db.add(permission)
            permissions[name] = permission
    db.flush()

    roles = {
        role.name: role
        for role in db.scalars(
            select(Role).where(Role.name.in_(DEFAULT_ROLES.keys()))
        ).all()
    }
    new_roles: set[str] = set()
    for name, description in DEFAULT_ROLES.items():
        if name not in roles:
            role = Role(name=name, description=description)
            db.add(role)
            roles[name] = role
            new_roles.add(name)
    db.flush()

    for role_name in new_roles:
        permission_names = (
            PERMISSION_CATALOG.keys()
            if role_name == "admin"
            else ("teams.read",)
        )
        for permission_name in permission_names:
            roles[role_name].permissions.append(permissions[permission_name])
    db.flush()
    return roles


def assign_role(db: Session, user_id: int, role_id: int) -> None:
    assignment_exists = db.execute(
        user_roles.select().where(
            user_roles.c.user_id == user_id,
            user_roles.c.role_id == role_id,
        )
    ).first()
    if assignment_exists is None:
        db.execute(user_roles.insert().values(user_id=user_id, role_id=role_id))


def list_permissions(
    db: Session,
    *,
    limit: int,
    offset: int,
) -> list[Permission]:
    return list(
        db.scalars(
            select(Permission)
            .order_by(Permission.name)
            .limit(limit)
            .offset(offset)
        ).all()
    )


def list_roles(
    db: Session,
    *,
    limit: int,
    offset: int,
) -> list[Role]:
    return list(
        db.scalars(
            select(Role)
            .options(selectinload(Role.permissions))
            .order_by(Role.name)
            .limit(limit)
            .offset(offset)
        ).all()
    )


def update_role_permissions(
    db: Session,
    role_name: str,
    permission_names: set[str],
) -> Role:
    role = db.scalar(select(Role).where(Role.name == role_name))
    if role is None:
        raise HTTPException(status_code=404, detail="Role not found")

    permissions = list(
        db.scalars(
            select(Permission).where(Permission.name.in_(permission_names))
        ).all()
    )
    if len(permissions) != len(permission_names):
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

    role.permissions = permissions
    db.commit()
    return role


def update_user_roles(
    db: Session,
    user_id: int,
    role_names: set[str],
) -> list[str]:
    from app.domains.users.models import User

    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    db.scalar(
        select(Role.id)
        .where(Role.name == "admin")
        .with_for_update()
    )

    roles = list(
        db.scalars(select(Role).where(Role.name.in_(role_names))).all()
    )
    if len(roles) != len(role_names):
        raise HTTPException(status_code=422, detail="Unknown role")

    manage_permission_id = db.scalar(
        select(Permission.id).where(Permission.name == "permissions.manage")
    )
    if manage_permission_id is None:
        raise RuntimeError("The permissions.manage permission is not configured")

    user_has_admin_access = db.scalar(
        select(user_roles.c.user_id)
        .join(role_permissions, role_permissions.c.role_id == user_roles.c.role_id)
        .where(
            user_roles.c.user_id == user.id,
            role_permissions.c.permission_id == manage_permission_id,
        )
        .limit(1)
    ) is not None
    selected_role_ids = [role.id for role in roles]
    new_has_admin_access = db.scalar(
        select(role_permissions.c.role_id)
        .where(
            role_permissions.c.role_id.in_(selected_role_ids),
            role_permissions.c.permission_id == manage_permission_id,
        )
        .limit(1)
    ) is not None
    if user_has_admin_access and not new_has_admin_access:
        other_admin = db.scalar(
            select(user_roles.c.user_id)
            .join(User, User.id == user_roles.c.user_id)
            .join(role_permissions, role_permissions.c.role_id == user_roles.c.role_id)
            .where(
                User.is_active.is_(True),
                user_roles.c.user_id != user.id,
                role_permissions.c.permission_id == manage_permission_id,
            )
            .limit(1)
        )
        if other_admin is None:
            raise HTTPException(
                status_code=409,
                detail="Cannot remove the last active administrator",
            )

    user.roles = roles
    db.commit()
    return sorted(role_names)
