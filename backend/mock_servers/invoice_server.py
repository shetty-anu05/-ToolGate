from fastapi import FastAPI
from pydantic import BaseModel
from app.mock_tools.invoice_tool import create_invoice

app = FastAPI(title="ToolGate Mock Invoice Server")

class InvoiceRequest(BaseModel):
    customer_id: str
    amount: float

@app.get("/health")
def health():
    return {"status": "healthy", "service": "invoice"}

@app.post("/execute")
def execute(request: InvoiceRequest):
    return create_invoice(
        customer_id=request.customer_id,
        amount=request.amount
    )
