from datetime import datetime, timezone


def send_email(recipient: str, subject: str, body: str):
    """Simulate sending an email without contacting external services."""

    if not isinstance(recipient, str) or not recipient.strip():
        return {
            "success": False,
            "error": "A valid recipient is required."
        }

    if not isinstance(subject, str) or not subject.strip():
        return {
            "success": False,
            "error": "Email subject is required."
        }

    if not isinstance(body, str) or not body.strip():
        return {
            "success": False,
            "error": "Email body is required."
        }

    return {
        "success": True,
        "message": "Mock email sent successfully.",
        "recipient": recipient,
        "subject": subject,
        "sent_at": datetime.now(timezone.utc).isoformat(),
        "mode": "SIMULATION_ONLY"
    }
