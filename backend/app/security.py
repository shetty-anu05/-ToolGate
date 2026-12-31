import hashlib

from sqlalchemy.orm import Session
from app.models import Agent


def hash_api_key(api_key: str) -> str:

    return hashlib.sha256(
        api_key.encode("utf-8")
    ).hexdigest()


def authenticate_agent(
    db: Session,
    api_key: str
):

    if not api_key:
        return None

    key_hash = hash_api_key(api_key)

    agent = (
        db.query(Agent)
        .filter(
            Agent.api_key_hash == key_hash,
            Agent.is_active == True
        )
        .first()
    )

    return agent