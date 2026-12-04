from sqlalchemy.orm import Session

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
    permissions: dict[str, Permission] = {}
    for name, description in PERMISSION_CATALOG.items():
        permission = db.query(Permission).filter_by(name=name).one_or_none()
        if permission is None:
            permission = Permission(name=name, description=description)
            db.add(permission)
        permissions[name] = permission
    db.flush()

    roles: dict[str, Role] = {}
    new_roles: set[str] = set()
    for name, description in DEFAULT_ROLES.items():
        role = db.query(Role).filter_by(name=name).one_or_none()
        if role is None:
            role = Role(name=name, description=description)
            db.add(role)
            new_roles.add(name)
        roles[name] = role
    db.flush()

    for role_name in new_roles:
        permission_names = (
            PERMISSION_CATALOG.keys()
            if role_name == "admin"
            else ("teams.read",)
        )
        for permission_name in permission_names:
            db.execute(
                role_permissions.insert().values(
                    role_id=roles[role_name].id,
                    permission_id=permissions[permission_name].id,
                )
            )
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
