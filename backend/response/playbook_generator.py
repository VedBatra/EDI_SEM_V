"""Playbook generation entrypoint (delegates to the Scribe Agent)."""
from __future__ import annotations

from sqlalchemy.orm import Session

from backend.agents.scribe_agent import generate_and_store
from backend.database.models import Incident, ResponsePlaybook


def generate_for_incident(db: Session, incident: Incident) -> ResponsePlaybook:
    return generate_and_store(db, incident)
