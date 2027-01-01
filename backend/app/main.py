
import os
import json

from datetime import datetime, timedelta, timezone

from fastapi import (
    FastAPI,
    Depends,
    Header,
    HTTPException
)

from sqlalchemy.orm import Session
from sqlalchemy import text

from app.database import Base, engine, get_db

from app.models import (
    Agent,
    Policy,
    AuditLog,
    ApprovalRequest
)

from app.security import (
    authenticate_agent,
    hash_api_key
)

from app.gateway import (
    evaluate_request,
    execute_tool,
    create_audit_log
)

from app.schemas import (
    ToolRequest,
    ApprovalDecision
)


app = FastAPI(
    title="ToolGate",
    description="Least-Privilege Gateway for AI Agent Tool Calls",
    version="1.0.0"
)


Base.metadata.create_all(bind=engine)


ADMIN_KEY = os.getenv(
    "TOOLGATE_ADMIN_KEY",
    "tg_demo_admin_key"
)

APPROVAL_TIMEOUT_MINUTES = int(
    os.getenv("TOOLGATE_APPROVAL_TIMEOUT_MINUTES", "5")
)


def expire_if_needed(db, approval):
    """Expire pending approvals and record the expiration in the audit log."""

    if approval.status != "PENDING":
        return False

    now = datetime.now(timezone.utc)
    expiry = approval.expires_at

    if expiry is None:
        created = approval.created_at

        if created is None:
            expiry = now + timedelta(
                minutes=APPROVAL_TIMEOUT_MINUTES
            )
        else:
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)

            expiry = created + timedelta(
                minutes=APPROVAL_TIMEOUT_MINUTES
            )

        approval.expires_at = expiry

    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)

    if now >= expiry:
        approval.status = "EXPIRED"
        approval.reviewed_at = now

        create_audit_log(
            db,
            approval.agent_name,
            approval.tool_name,
            approval.action,
            "EXPIRED",
            "Approval request expired before administrator review."
        )

        return True

    return False


def require_admin(x_admin_key: str = Header(default=None)):
    if x_admin_key != ADMIN_KEY:
        raise HTTPException(
            status_code=401,
            detail="Invalid administrator credentials."
        )


def load_sample_data(db: Session):
    agent = (
        db.query(Agent)
        .filter(Agent.name == "research-agent")
        .first()
    )

    if agent is None:
        agent = Agent(
            name="research-agent",
            api_key_hash=hash_api_key(
                "tg_demo_research_key"
            ),
            role="researcher",
            is_active=True
        )

        db.add(agent)
        db.commit()

    sample_policies = [
        {
            "tool_name": "file_reader",
            "action": "read",
            "permission": "ALLOW",
            "reason": "Research agents can read approved files."
        },
        {
            "tool_name": "database",
            "action": "read",
            "permission": "ALLOW",
            "reason": "Research agents can read approved database records."
        },
        {
            "tool_name": "file_manager",
            "action": "delete",
            "permission": "DENY",
            "reason": "Research agents cannot delete files."
        },
        {
            "tool_name": "file_manager",
            "action": "write",
            "permission": "APPROVAL",
            "reason": "File modifications require administrator approval."
        }
    ]

    for item in sample_policies:
        existing = (
            db.query(Policy)
            .filter(
                Policy.agent_name == "research-agent",
                Policy.tool_name == item["tool_name"],
                Policy.action == item["action"]
            )
            .first()
        )

        if existing is None:
            db.add(
                Policy(
                    agent_name="research-agent",
                    **item
                )
            )

    db.commit()


@app.on_event("startup")
def startup():
    db = next(get_db())

    try:
        load_sample_data(db)
    finally:
        db.close()


@app.get("/")
def root():
    return {
        "application": "ToolGate",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/health")
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))

        return {
            "status": "healthy",
            "database": "connected"
        }

    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Database unavailable"
        )


@app.post("/gateway/request")
def tool_request(
    request: ToolRequest,
    x_agent_key: str = Header(default=None),
    db: Session = Depends(get_db)
):
    agent = authenticate_agent(db, x_agent_key)

    if agent is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or inactive agent credentials."
        )

    evaluation = evaluate_request(
        db=db,
        agent_name=agent.name,
        tool_name=request.tool_name,
        action=request.action,
        resource=request.resource,
        role=agent.role,
        user_id=request.user_id,
        task_id=request.task_id,
        task_description=request.task_description,
        task_scope=request.task_scope,
        arguments=request.parameters
    )

    decision = evaluation["decision"]
    reason = evaluation["reason"]
        # DRY RUN: Evaluate and log the decision without executing anything.
    if request.dry_run:

        dry_run_decisions = {
            "ALLOW": "WOULD_ALLOW",
            "DENY": "WOULD_DENY",
            "PENDING": "WOULD_REQUIRE_APPROVAL"
        }

        audit_decision = dry_run_decisions.get(
            decision,
            "WOULD_DENY"
        )

        create_audit_log(
            db,
            agent.name,
            request.tool_name,
            request.action,
            audit_decision,
            f"DRY RUN: {reason}"
        )

        return {
            "decision": "DRY_RUN",
            "would_decide": decision,
            "audit_decision": audit_decision,
            "reason": reason,
            "executed": False,
            "result": None
        }

    # PENDING: Send sensitive operations to administrator approval.
    if decision == "PENDING":

        content = request.parameters.get("content")

        if request.tool_name in {"file_manager", "file_store"} and request.action == "write":
            if not isinstance(content, str):
                raise HTTPException(
                    status_code=422,
                    detail="Write requests must include string content in parameters.content."
                )

        approval = ApprovalRequest(
            agent_name=agent.name,
            tool_name=request.tool_name,
            action=request.action,
            resource=request.resource,
            content=(
                content if isinstance(content, str) else None
            ),
            parameters_json=json.dumps(request.parameters),
            status="PENDING",
            reason=reason,
            expires_at=(
                datetime.now(timezone.utc)
                + timedelta(minutes=APPROVAL_TIMEOUT_MINUTES)
            )
        )

        db.add(approval)
        db.commit()
        db.refresh(approval)

        create_audit_log(
            db,
            agent.name,
            request.tool_name,
            request.action,
            "PENDING",
            reason
        )

        return {
            "decision": "PENDING",
            "approval_id": approval.id,
            "reason": reason,
            "message": "Waiting for administrator approval."
        }

    # DENY: Do not execute the requested tool.
    if decision == "DENY":

        create_audit_log(
            db,
            agent.name,
            request.tool_name,
            request.action,
            "DENY",
            reason
        )

        return {
            "decision": "DENY",
            "reason": reason,
            "result": None
        }

    # ALLOW: Execute the authorized operation.
    result = execute_tool(
        request.tool_name,
        request.action,
        request.resource,
        request.parameters
    )

    create_audit_log(
        db,
        agent.name,
        request.tool_name,
        request.action,
        "ALLOW",
        reason
    )

    return {
        "decision": "ALLOW",
        "reason": reason,
        "result": result
    }


@app.get("/approvals")
def list_approvals(
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    approvals = (
        db.query(ApprovalRequest)
        .order_by(ApprovalRequest.id.desc())
        .all()
    )

    changed = False

    for approval in approvals:
        if expire_if_needed(db, approval):
            changed = True

    if changed:
        db.commit()

    return [
        {
            "id": a.id,
            "agent": a.agent_name,
            "tool": a.tool_name,
            "action": a.action,
            "resource": a.resource,
            "status": a.status,
            "reason": a.reason,
            "created_at": a.created_at,
            "expires_at": a.expires_at,
            "reviewed_at": a.reviewed_at
        }
        for a in approvals
    ]


@app.get("/agent/approvals/{approval_id}")
def get_agent_approval_status(
    approval_id: int,
    x_agent_key: str = Header(default=None),
    db: Session = Depends(get_db)
):
    agent = authenticate_agent(db, x_agent_key)

    if agent is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or inactive agent credentials."
        )

    approval = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.id == approval_id)
        .first()
    )

    if approval is None or approval.agent_name != agent.name:
        raise HTTPException(
            status_code=404,
            detail="Approval request not found."
        )

    if expire_if_needed(db, approval):
        db.commit()

    return {
        "approval_id": approval.id,
        "status": approval.status,
        "reason": approval.reason,
        "created_at": approval.created_at,
        "expires_at": approval.expires_at,
        "reviewed_at": approval.reviewed_at
    }


@app.post("/approvals/{approval_id}/decision")
def review_approval(
    approval_id: int,
    request: ApprovalDecision,
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    approval = (
        db.query(ApprovalRequest)
        .filter(ApprovalRequest.id == approval_id)
        .first()
    )

    if approval is None:
        raise HTTPException(
            status_code=404,
            detail="Approval not found."
        )

    if approval.status != "PENDING":
        raise HTTPException(
            status_code=409,
            detail="This request has already been reviewed."
        )

    if expire_if_needed(db, approval):
        db.commit()

        raise HTTPException(
            status_code=409,
            detail="This approval request has expired."
        )

    if request.decision == "APPROVE":

        try:
            parameters = json.loads(
                approval.parameters_json or "{}"
            )
        except (json.JSONDecodeError, TypeError):
            raise HTTPException(
                status_code=400,
                detail="Stored approval parameters are invalid."
            )

        if not isinstance(parameters, dict):
            raise HTTPException(
                status_code=400,
                detail="Stored approval parameters must be an object."
            )

        result = execute_tool(
            approval.tool_name,
            approval.action,
            approval.resource,
            parameters
        )

        if not isinstance(result, dict) or not result.get("success"):
            raise HTTPException(
                status_code=400,
                detail={
                    "message": "Approved request could not be executed.",
                    "result": result
                }
            )

        approval.status = "APPROVED"
        audit_decision = "APPROVED"

    else:
        result = None
        approval.status = "REJECTED"
        audit_decision = "REJECTED"

    approval.reviewed_at = datetime.now(timezone.utc)

    create_audit_log(
        db,
        approval.agent_name,
        approval.tool_name,
        approval.action,
        audit_decision,
        f"Administrator decision: {audit_decision}. {approval.reason}"
    )

    db.commit()

    return {
        "approval_id": approval.id,
        "status": approval.status,
        "result": result
    }


@app.get("/agents")
def list_agents(db: Session = Depends(get_db)):
    agents = db.query(Agent).all()

    return [
        {
            "id": a.id,
            "name": a.name,
            "role": a.role,
            "active": a.is_active
        }
        for a in agents
    ]


@app.get("/policies")
def list_policies(db: Session = Depends(get_db)):
    policies = db.query(Policy).all()

    return [
        {
            "id": p.id,
            "agent": p.agent_name,
            "tool": p.tool_name,
            "action": p.action,
            "permission": p.permission,
            "reason": p.reason
        }
        for p in policies
    ]


@app.get("/audit-logs")
def list_audit_logs(db: Session = Depends(get_db)):
    logs = (
        db.query(AuditLog)
        .order_by(AuditLog.id.desc())
        .all()
    )

    return [
        {
            "id": log.id,
            "agent": log.agent_name,
            "tool": log.tool_name,
            "action": log.action,
            "decision": log.decision,
            "reason": log.reason,
            "timestamp": log.timestamp
        }
        for log in logs
    ]

