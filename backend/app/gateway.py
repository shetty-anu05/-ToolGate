
import json
import subprocess
from pathlib import Path

from sqlalchemy.orm import Session

from app.models import AuditLog
from app.mock_tools.file_reader import read_file, write_file
from app.mock_tools.database_tool import read_records


BACKEND_DIR = Path(__file__).resolve().parent.parent
OPA_PATH = BACKEND_DIR / "bin" / "opa.exe"
POLICY_PATH = BACKEND_DIR / "policies" / "toolgate.rego"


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
    arguments: dict | None = None
):
    """Evaluate a tool request using OPA. Fail closed if OPA fails."""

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
            "description": task_description
        },
        "tool": {
            "name": tool_name,
            "action": action,
            "resource": resource
        },
        "arguments": arguments or {}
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
            or value.get("decision") not in {"ALLOW", "DENY", "PENDING"}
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
            "reason": "Unable to obtain a valid authorization decision from OPA."
        }


def execute_tool(
    tool_name: str,
    action: str,
    resource: str,
    parameters: dict | None = None
):
    parameters = parameters or {}

    if tool_name == "file_reader" and action == "read":
        return read_file(resource)

    if tool_name == "database" and action == "read":
        return read_records(resource)

    if tool_name == "file_manager" and action == "write":
        content = parameters.get("content")

        if not isinstance(content, str):
            return {
                "success": False,
                "error": "File content must be provided as a string."
            }

        return write_file(resource, content)

    return {
        "success": False,
        "error": "Tool or action is not supported."
    }


def create_audit_log(
    db: Session,
    agent_name: str,
    tool_name: str,
    action: str,
    decision: str,
    reason: str
):
    log = AuditLog(
        agent_name=agent_name,
        tool_name=tool_name,
        action=action,
        decision=decision,
        reason=reason
    )

    db.add(log)
    db.commit()
