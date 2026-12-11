"""API endpoint tests (FastAPI TestClient against the test DB)."""
from __future__ import annotations


def test_health(api_client):
    r = api_client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_stats(api_client):
    r = api_client.get("/api/stats")
    assert r.status_code == 200
    body = r.json()
    assert body["total_events"] > 0
    assert body["llm_available"] is False  # Ollama not running in tests


def test_event_list_and_detail(api_client):
    r = api_client.get("/api/events", params={"limit": 5})
    assert r.status_code == 200
    events = r.json()
    assert len(events) == 5
    eid = events[0]["id"]
    r2 = api_client.get(f"/api/events/{eid}")
    assert r2.status_code == 200
    r404 = api_client.get("/api/events/999999")
    assert r404.status_code == 404


def test_validation_error(api_client):
    r = api_client.get("/api/events", params={"limit": 99999})
    assert r.status_code == 422  # pydantic validation


def test_policy_documents_and_search(api_client):
    r = api_client.get("/api/compliance/policy-documents")
    assert r.status_code == 200
    docs = r.json()
    assert any("NIST" in d["doc_title"] for d in docs)
    r2 = api_client.get("/api/compliance/policy-search",
                        params={"q": "account lockout repeated failures"})
    assert r2.status_code == 200
    assert r2.json()


def test_approval_flow(api_client, db_session):
    # build an incident + decision first
    from tests.test_agents_and_response import _prepare_incident
    inc = _prepare_incident(db_session)
    from backend.agents.lawyer_agent import evaluate_and_store
    from backend.response.simulation import propose_action, decide
    pd = evaluate_and_store(db_session, inc, "ISOLATE_HOST", "adm-01", "e2e")
    ar = propose_action(db_session, inc, "ISOLATE_HOST", "adm-01", "e2e",
                        compliance=pd)
    r = api_client.get("/api/approvals")
    assert r.status_code == 200
    ids = [a["action_id"] for a in r.json()]
    assert ar.action_id in ids

    if ar.status == "PENDING":
        r2 = api_client.post("/api/approvals/decide",
                             json={"action_id": ar.action_id,
                                    "approve": True, "decided_by": "test"})
        assert r2.status_code == 200
        assert r2.json()["execution_status"] in ("SIMULATED", "CANCELLED",
                                                 "AWAITING_APPROVAL")
    r404 = api_client.post("/api/approvals/decide",
                            json={"action_id": "NOPE", "approve": True})
    assert r404.status_code == 404


def test_audit_logs_endpoint(api_client):
    r = api_client.get("/api/audit-logs", params={"limit": 50})
    assert r.status_code == 200
    assert isinstance(r.json(), list)
