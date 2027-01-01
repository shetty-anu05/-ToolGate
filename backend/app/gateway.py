
import json
import subprocess
import urllib.request
import urllib.error

from pathlib import Path
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from app.models import AuditLog
from app.mock_tools.file_reader import read_file, write_file
from app.mock_tools.database_tool import read_records


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

BACKEND_DIR = Path(__file__).resolve().parent.parent

OPA_PATH = BACKEND_DIR / "bin" / "opa.exe"
POLICY_PATH = BACKEND_DIR / "policies" / "toolgate.rego"

BUSINESS_TIMEZONE = ZoneInfo("Asia/Kolkata")

MOCK_SERVERS = {
    "email": "http://127.0.0.1:8101",
    "invoice": "http://127.0.0.1:8102",
    "file_store": "http://127.0.0.1:8103"
}


# --------------------------------------------------
# RATE LIMITING
# --------------------------------------------------

def get_recent_call_count(
    db: Session,
    agent_name: str,
    tool_name: str
) -> int:
    """Count this agent's requests to this tool in the previous 60 seconds."""

    cutoff = datetime.now(timezone.utc) - timedelta(seconds=60)

    logs = (
        db.query(AuditLog)
        .filter(
            AuditLog.agent_name == agent_name,
            AuditLog.tool_name == tool_name
        )
        .all()
    )

    count = 0

    for log in logs:
        if log.timestamp is None:
            continue

        timestamp = log.timestamp

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        if timestamp >= cutoff:
            count += 1

    return count


# --------------------------------------------------
# OPA POLICY EVALUATION
# --------------------------------------------------

def evaluate_request(
    db: Session,
    agent_name: str,
    tool_name: str,
    action: str,
    resource: str = "",
    role: str = "agent",
    user_id: str = "demo-user",
    task_id: str = "task-unknown",
    task_description: str = "Tool execution request",
    task_scope: str = "research",
    arguments: dict | None = None
):
    """Evaluate tool authorization using OPA. Fail closed on errors."""

    now = datetime.now(BUSINESS_TIMEZONE)

    calls_last_minute = get_recent_call_count(
        db,
        agent_name,
        tool_name
    )

    input_data = {
        "agent": {
            "name": agent_name,
            "role": role
        },
        "user": {
            "id": user_id
        },
        "task": {
            "id": task_id,
            "description": task_description,
            "scope": task_scope
        },
        "tool": {
            "name": tool_name,
            "action": action,
            "resource": resource
        },
        "arguments": arguments or {},
        "context": {
            "hour": now.hour,
            "calls_last_minute": calls_last_minute,
            "timezone": "Asia/Kolkata"
        }
    }

    if not OPA_PATH.is_file() or not POLICY_PATH.is_file():
        return {
            "decision": "DENY",
            "reason": "OPA executable or policy file is unavailable."
        }

    try:
        result = subprocess.run(
            [
                str(OPA_PATH),
                "eval",
                "--format=json",
                "--data",
                str(POLICY_PATH),
                "--stdin-input",
                "data.toolgate.authz.decision"
            ],
            input=json.dumps(input_data),
            capture_output=True,
            text=True,
            timeout=10,
            check=False
        )

        if result.returncode != 0:
            return {
                "decision": "DENY",
                "reason": "OPA policy evaluation failed."
            }

        output = json.loads(result.stdout)

        value = output["result"][0]["expressions"][0]["value"]

        if (
            not isinstance(value, dict)
            or value.get("decision") not in {
                "ALLOW",
                "DENY",
                "PENDING"
            }
            or not isinstance(value.get("reason"), str)
        ):
            raise ValueError("Invalid OPA decision.")

        return value

    except (
        subprocess.TimeoutExpired,
        OSError,
        json.JSONDecodeError,
        KeyError,
        IndexError,
        TypeError,
        ValueError
    ):
        return {
            "decision": "DENY",
            "reason": (
                "Unable to obtain a valid authorization decision from OPA."
            )
        }


# --------------------------------------------------
# INDEPENDENT MOCK HTTP SERVER COMMUNICATION
# --------------------------------------------------

def call_mock_server(
    url: str,
    payload: dict
):
    """Send an authorized request to an independent mock HTTP service."""

    data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=10
        ) as response:

            result = json.loads(
                response.read().decode("utf-8")
            )

        if not isinstance(result, dict):
            return {
                "success": False,
                "error": "Mock server returned an invalid response."
            }

        return result

    except urllib.error.HTTPError as error:
        return {
            "success": False,
            "error": f"Mock server HTTP error: {error.code}"
        }

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError
    ):
        return {
            "success": False,
            "error": "Mock tool server is unavailable. Execution failed."
        }

    except (
        json.JSONDecodeError,
        UnicodeDecodeError
    ):
        return {
            "success": False,
            "error": "Mock server returned invalid JSON."
        }


# --------------------------------------------------
# TOOL EXECUTION
# --------------------------------------------------

def execute_tool(
    tool_name: str,
    action: str,
    resource: str,
    parameters: dict | None = None
):
    """Execute a tool after the gateway authorizes the request."""

    parameters = parameters or {}

    # Existing local file reader
    if tool_name == "file_reader" and action == "read":

        return read_file(resource)

    # Existing local database reader
    if tool_name == "database" and action == "read":

        return read_records(resource)

    # Existing local file manager
    if tool_name == "file_manager" and action == "write":

        content = parameters.get("content")

        if not isinstance(content, str):
            return {
                "success": False,
                "error": "File content must be provided as a string."
            }

        return write_file(resource, content)

    # Independent email HTTP server
    if tool_name == "email" and action == "send":

        return call_mock_server(
            f"{MOCK_SERVERS['email']}/execute",
            {
                "recipient": parameters.get("recipient"),
                "subject": parameters.get("subject"),
                "body": parameters.get("body")
            }
        )

    # Independent invoice HTTP server
    if tool_name == "invoice" and action == "issue":

        return call_mock_server(
            f"{MOCK_SERVERS['invoice']}/execute",
            {
                "customer_id": parameters.get("customer_id"),
                "amount": parameters.get("amount")
            }
        )

    # Independent file-store HTTP server: READ
    if tool_name == "file_store" and action == "read":

        return call_mock_server(
            f"{MOCK_SERVERS['file_store']}/read",
            {
                "resource": resource
            }
        )

    # Independent file-store HTTP server: WRITE
    if tool_name == "file_store" and action == "write":

        return call_mock_server(
            f"{MOCK_SERVERS['file_store']}/write",
            {
                "resource": resource,
                "content": parameters.get("content")
            }
        )

    return {
        "success": False,
        "error": "Tool or action is not supported."
    }


# --------------------------------------------------
# AUDIT LOGGING
# --------------------------------------------------

def create_audit_log(
    db: Session,
    agent_name: str,
    tool_name: str,
    action: str,
    decision: str,
    reason: str
):
    """Record every authorization decision in SQLite."""

    log = AuditLog(
        agent_name=agent_name,
        tool_name=tool_name,
        action=action,
        decision=decision,
        reason=reason
    )

    db.add(log)
    db.commit()
