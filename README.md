# ToolGate
## Least-Privilege Gateway for AI Agent Tool Calls

**Developer:** Anvitha Shetty

**GitHub:** https://github.com/shetty-anu05

ToolGate is a security gateway for controlling AI agent access to tools and resources using Open Policy Agent (OPA).

## Features
- Agent API-key authentication
- OPA and Rego authorization
- ALLOW, DENY and PENDING decisions
- Default-deny security
- Administrator approval workflow
- Audit logging
- Fail-closed behaviour
- FastAPI REST API

## Technology Stack
- Python
- FastAPI
- Open Policy Agent (OPA)
- Rego
- SQLAlchemy
- SQLite

## Architecture
See [Architecture Documentation](docs/ARCHITECTURE.md).

## Installation
1. Clone the repository.
2. Enter the backend directory.
3. Create and activate a Python virtual environment.
4. Install dependencies using requirements.txt.

## Run
```bash
python -m uvicorn app.main:app --reload
```

API documentation: http://127.0.0.1:8000/docs

## Run Policy Tests
```powershell
.\\bin\\opa.exe test .\\policies\\toolgate.rego .\\tests\\toolgate_test.rego -v
```

## Project Status
Under development.
