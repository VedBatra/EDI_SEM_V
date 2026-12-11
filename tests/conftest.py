"""Shared fixtures: isolated test database and FastAPI TestClient.

Tests never touch the live cyber_defense.db; they use a temp SQLite file.
"""
from __future__ import annotations

import os
import tempfile

import pytest


@pytest.fixture(scope="session")
def test_db_url(tmp_path_factory):
    db_dir = tmp_path_factory.mktemp("cda_test_db")
    db_file = db_dir / "test_cyber_defense.db"
    url = f"sqlite:///{db_file}"
    os.environ["CDA_TEST_DATABASE_URL"] = url
    return url


@pytest.fixture()
def db_session(test_db_url):
    """Fresh schema + seeded environment + small ingested dataset."""
    # Point config at the test DB before importing the app modules
    os.environ["DATABASE_URL"] = test_db_url
    # reload settings so the URL is picked up
    import importlib
    import backend.config as cfg
    importlib.reload(cfg)
    import backend.database.db as dbm
    import backend.database.models as models
    import backend.database.seed as seed
    import backend.dataset.generator as gen

    dbm.engine.dispose()
    dbm.engine = __import__("sqlalchemy").create_engine(
        test_db_url, connect_args={"check_same_thread": False})
    dbm.SessionLocal.configure(bind=dbm.engine)

    models.Base.metadata.drop_all(dbm.engine)
    models.Base.metadata.create_all(dbm.engine)

    with dbm.SessionLocal() as s:
        seed.seed_assets_users(s)
        ds = gen.generate_dataset(target_size=1500, seed=99)
        seed.ingest_events(s, ds.events)
        yield s


@pytest.fixture()
def api_client(test_db_url, db_session, monkeypatch):
    """FastAPI TestClient bound to the same session-scoped test DB."""
    os.environ["DATABASE_URL"] = test_db_url
    from fastapi.testclient import TestClient
    import backend.database.db as dbm
    import backend.main as appmod

    # override the dependency with a proper generator (FastAPI closes it)
    def _override_get_db():
        yield db_session

    appmod.app.dependency_overrides[dbm.get_db] = _override_get_db
    client = TestClient(appmod.app)
    yield client
    appmod.app.dependency_overrides.clear()
