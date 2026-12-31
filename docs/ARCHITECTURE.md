# ToolGate Architecture

## Overview

ToolGate is a least-privilege authorization gateway for AI agent tool calls. It evaluates requests before allowing agents to access tools or resources.

## Architecture Components

1. AI Agent
   - Sends tool execution requests.
   - Provides agent identity, user identity, task context and tool arguments.

2. FastAPI Gateway
   - Receives and validates requests.
   - Authenticates agents.
   - Sends authorization input to OPA.
   - Executes permitted mock tools.
   - Handles approval requests.

3. Open Policy Agent (OPA)
   - Evaluates Rego authorization policies.
   - Returns ALLOW, DENY or PENDING.
   - Defaults to DENY when no policy matches.

4. Mock Tool Services
   - File reader.
   - File manager.
   - Database reader.

5. Approval System
   - Stores requests requiring administrator approval.
   - Supports approval and rejection.

6. Audit Logging
   - Records authorization decisions and reasons.

7. SQLite Database
   - Stores agents, policies, approval requests and audit logs.

## Request Flow

1. An AI agent sends a tool request to the FastAPI gateway.
2. The gateway authenticates the agent and validates the request.
3. The gateway constructs an authorization input containing agent, user, task, tool and arguments.
4. OPA evaluates the request against Rego policies.
5. ALLOW requests proceed to supported tool execution.
6. DENY requests are blocked.
7. PENDING requests enter the administrator approval workflow.
8. Authorization decisions are recorded in audit logs.

## Security Principles

- Least-privilege access.
- Default-deny authorization.
- Policy-based access control.
- Administrator approval for sensitive operations.
- Auditability.
- Fail-closed behaviour when OPA is unavailable.
