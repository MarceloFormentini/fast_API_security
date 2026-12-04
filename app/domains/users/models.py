from sqlalchemy import Boolean, Column, Integer, String, false, true

from app.infrastructure.database.session import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, nullable=False, default=True, server_default=true())
    mfa_secret = Column(String(512), nullable=True)
    mfa_enabled = Column(Boolean, nullable=False, default=False, server_default=false())
    mfa_last_counter = Column(Integer, nullable=True)
