"""Pydantic request/response schemas."""
from __future__ import annotations

import datetime as dt
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EventOut(BaseModel):
    id: int
    event_uid: str
    timestamp: dt.datetime
    src_ip: str
    dst_ip: str
    src_hostname: str
    dst_hostname: str
    username: str
    event_type: str
    auth_status: str
    failed_login_count: int
    request_count: int
    data_transferred_mb: float
    severity: str
    attack_category: str
    is_attack: bool
    is_anomalous: bool | None
    anomaly_score: float | None
    scenario_id: str | None
    dataset_split: str | None

    model_config = ConfigDict(from_attributes=True)


class IncidentOut(BaseModel):
    id: int
    incident_uid: str
    title: str
    detected_at: dt.datetime
    attack_category: str
    severity: str
    status: str
    affected_assets: list
    affected_users: list
    summary: str | None
    scenario_id: str | None

    model_config = ConfigDict(from_attributes=True)


class GenerateDatasetRequest(BaseModel):
    size: int = Field(default=20000, ge=100, le=200000)
    seed: int = 42
    attack_share: float = Field(default=0.30, ge=0.05, le=0.60)


class GenerateDatasetResponse(BaseModel):
    status: str
    events_generated: int
    events_ingested: int
    stats: dict


class TrainRequest(BaseModel):
    tune_recall: float = Field(default=0.75, ge=0.1, le=1.0)


class TrainResponse(BaseModel):
    status: str
    metrics: dict
    model_path: str


class InvestigateRequest(BaseModel):
    incident_uid: str


class InvestigateResponse(BaseModel):
    incident_uid: str
    analysis: dict


class EvaluateActionRequest(BaseModel):
    incident_uid: str
    action_type: str
    target: str
    justification: str = ""


class PolicyDecisionOut(BaseModel):
    incident_id: int
    decision: str
    reason: str
    relevant_policy: str | None
    risk_level: str
    evidence_count: int

    model_config = ConfigDict(from_attributes=True)


class DecideRequest(BaseModel):
    action_id: str
    approve: bool
    decided_by: str = "soc-lead"


class StatsResponse(BaseModel):
    total_events: int
    total_anomalies: int
    total_incidents: int
    critical_incidents: int
    open_incidents: int
    resolved_incidents: int
    attack_distribution: dict
    severity_distribution: dict
    llm_available: bool


class ErrorResponse(BaseModel):
    detail: str
