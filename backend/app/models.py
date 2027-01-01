from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text
from datetime import datetime, timezone

from app.database import Base


class Agent(Base):
    __tablename__ = "agents"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    api_key_hash = Column(String, nullable=False, unique=True)
    role = Column(String, default="agent")
    is_active = Column(Boolean, default=True)


class Policy(Base):
    __tablename__ = "policies"

    id = Column(Integer, primary_key=True, index=True)
    agent_name = Column(String, nullable=False)
    tool_name = Column(String, nullable=False)
    action = Column(String, nullable=False)
    permission = Column(String, nullable=False)
    reason = Column(Text, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    agent_name = Column(String)
    tool_name = Column(String)
    action = Column(String)
    decision = Column(String)
    reason = Column(Text)

    timestamp = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"

    id = Column(Integer, primary_key=True, index=True)

    agent_name = Column(String, nullable=False)
    tool_name = Column(String, nullable=False)
    action = Column(String, nullable=False)
    resource = Column(String, nullable=False)

    content = Column(Text, nullable=True)
    parameters_json = Column(Text, nullable=True)

    status = Column(String, default="PENDING")
    reason = Column(Text, nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )

    reviewed_at = Column(DateTime(timezone=True), nullable=True)

    expires_at = Column(DateTime(timezone=True), nullable=True)
