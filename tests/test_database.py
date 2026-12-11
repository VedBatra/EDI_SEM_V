"""Database CRUD, ingestion and relational integrity tests."""


def test_counts(db_session):
    from sqlalchemy import select, func
    from backend.database.models import Asset, SecurityEvent, User
    n_assets = db_session.scalar(select(func.count(Asset.id)))
    n_users = db_session.scalar(select(func.count(User.id)))
    n_events = db_session.scalar(select(func.count(SecurityEvent.id)))
    assert n_assets == 18
    assert n_users == 12
    assert n_events == 1500


def test_event_ingestion_fks(db_session):
    from sqlalchemy import select
    from backend.database.models import Asset, SecurityEvent
    e = db_session.execute(
        select(SecurityEvent).where(SecurityEvent.dest_asset_id.isnot(None))
    ).scalars().first()
    assert e is not None
    assert e.dest_asset_id is not None
    a = db_session.get(Asset, e.dest_asset_id)
    assert a.hostname == e.dst_hostname


def test_incident_crud(db_session):
    import uuid
    from backend.database.models import Incident
    inc = Incident(
        incident_uid=f"INC-{uuid.uuid4().hex[:8]}",
        title="test incident", attack_category="BRUTE_FORCE",
        severity="HIGH", event_ids=[1, 2], affected_assets=["auth-01"],
        affected_users=["a.mehta"])
    db_session.add(inc)
    db_session.commit()
    got = db_session.query(Incident).filter_by(
        attack_category="BRUTE_FORCE").first()
    got.status = "RESOLVED"
    db_session.commit()
    assert got.status == "RESOLVED"
    db_session.delete(got)
    db_session.commit()
    assert db_session.query(Incident).count() == 0


def test_audit_log_written(db_session):
    from backend.database.models import AuditLog
    db_session.add(AuditLog(actor="test", action="UNIT_TEST",
                             entity_type="test", entity_id="t1",
                             details={"ok": True}))
    db_session.commit()
    row = db_session.query(AuditLog).filter_by(entity_id="t1").one()
    assert row.details["ok"] is True
