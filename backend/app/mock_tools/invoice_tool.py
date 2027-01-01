from datetime import datetime, timezone
from uuid import uuid4


def create_invoice(customer_id: str, amount: float):
    """Simulate invoice creation without processing real payments."""

    if not isinstance(customer_id, str) or not customer_id.strip():
        return {
            "success": False,
            "error": "A valid customer ID is required."
        }

    if isinstance(amount, bool) or not isinstance(amount, (int, float)):
        return {
            "success": False,
            "error": "Invoice amount must be numeric."
        }

    if amount <= 0 or amount > 500:
        return {
            "success": False,
            "error": "Invoice amount must be between 0 and 500."
        }

    return {
        "success": True,
        "invoice_id": f"INV-{uuid4().hex[:8].upper()}",
        "customer_id": customer_id,
        "amount": round(amount, 2),
        "currency": "USD",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": "SIMULATION_ONLY"
    }
