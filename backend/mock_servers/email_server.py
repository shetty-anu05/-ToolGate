from fastapi import FastAPI
from pydantic import BaseModel
from app.mock_tools.email_tool import send_email

app = FastAPI(title="ToolGate Mock Email Server")

class EmailRequest(BaseModel):
    recipient: str
    subject: str
    body: str

@app.get("/health")
def health():
    return {"status": "healthy", "service": "email"}

@app.post("/execute")
def execute(request: EmailRequest):
    return send_email(
        recipient=request.recipient,
        subject=request.subject,
        body=request.body
    )
