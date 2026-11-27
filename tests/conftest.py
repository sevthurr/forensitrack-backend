import uuid
from datetime import datetime, timezone
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.database.core import Base, get_db
from src.entities.models import (
    Profile,
    Case,
    CaseAssignment,
    Evidence,
    CustodyTransfer,
    VerificationHistory,
    CaseNote,
    AuditLog,
)
from src.auth.dependencies import get_current_user
from src.evidence.storage import (
    StorageConflictError,
    StorageFileNotFoundError,
    StorageService,
    storage_service,
)
from src.main import app

# In-memory SQLite for test isolation
engine = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def db_session():
    connection = engine.connect()
    transaction = connection.begin()
    session = TestingSessionLocal(bind=connection)

    yield session

    session.close()
    if transaction.is_active:
        transaction.rollback()
    connection.close()


@pytest.fixture
def admin_user(db_session):
    user = Profile(
        id=uuid.uuid4(),
        full_name="Admin Chief",
        role="administrator",
        is_active=True,
        onboarding_status="completed",
    )
    db_session.add(user)
    db_session.commit()
    return {
        "id": user.id,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "onboarding_status": user.onboarding_status,
        "aal": "aal2",
    }


@pytest.fixture
def investigator_1(db_session):
    user = Profile(
        id=uuid.uuid4(),
        full_name="Detective Miller",
        role="investigator",
        is_active=True,
        onboarding_status="completed",
    )
    db_session.add(user)
    db_session.commit()
    return {
        "id": user.id,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "onboarding_status": user.onboarding_status,
        "aal": "aal2",
    }


@pytest.fixture
def investigator_2(db_session):
    user = Profile(
        id=uuid.uuid4(),
        full_name="Detective Holden",
        role="investigator",
        is_active=True,
        onboarding_status="completed",
    )
    db_session.add(user)
    db_session.commit()
    return {
        "id": user.id,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "onboarding_status": user.onboarding_status,
        "aal": "aal2",
    }


@pytest.fixture
def inactive_user(db_session):
    user = Profile(
        id=uuid.uuid4(),
        full_name="Suspended Agent",
        role="investigator",
        is_active=False,
        onboarding_status="completed",
    )
    db_session.add(user)
    db_session.commit()
    return {
        "id": user.id,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "onboarding_status": user.onboarding_status,
        "aal": "aal2",
    }


@pytest.fixture
def client(db_session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    test_client = TestClient(app)
    yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def as_user():
    def _switch(user):
        app.dependency_overrides[get_current_user] = lambda: user
    return _switch


class InMemoryTestStorage:
    """
    Explicit test-only storage double simulating private Supabase Storage buckets
    (no-upsert overwrite protection, 404 on missing objects, and cleanup support).
    """

    def __init__(self):
        self.buckets: dict[str, dict[str, bytes]] = {
            "evidence": {},
            "evidence-archive": {},
        }
        # Backwards-compatible alias for tests targeting the primary `evidence` bucket
        self.objects = self.buckets["evidence"]

    def _bucket(self, bucket_name: str | None) -> dict[str, bytes]:
        name = bucket_name or "evidence"
        if name not in self.buckets:
            self.buckets[name] = {}
        return self.buckets[name]

    def upload_file(
        self,
        storage_path: str,
        file_bytes: bytes,
        mime_type: str | None = None,
        *,
        bucket_name: str | None = None,
    ) -> str:
        store = self._bucket(bucket_name)
        if storage_path in store:
            raise StorageConflictError(
                f"Evidence object already exists at '{storage_path}' and cannot be overwritten."
            )
        store[storage_path] = file_bytes
        return storage_path

    def download_file(self, storage_path: str, *, bucket_name: str | None = None) -> bytes:
        store = self._bucket(bucket_name)
        if storage_path not in store:
            raise StorageFileNotFoundError(
                f"Evidence file not found in storage at '{storage_path}'."
            )
        return store[storage_path]

    def delete_file(self, storage_path: str, *, bucket_name: str | None = None) -> None:
        self._bucket(bucket_name).pop(storage_path, None)


@pytest.fixture(autouse=True)
def mock_storage(monkeypatch):
    """
    Isolates unit/API tests from live Supabase Storage by patching the
    storage_service singleton with an explicit in-memory test double.
    """
    store = InMemoryTestStorage()
    monkeypatch.setattr(storage_service, "upload_file", store.upload_file)
    monkeypatch.setattr(storage_service, "download_file", store.download_file)
    monkeypatch.setattr(storage_service, "delete_file", store.delete_file)
    return store


@pytest.fixture
def admin_client(client, admin_user):
    app.dependency_overrides[get_current_user] = lambda: admin_user
    return client


@pytest.fixture
def investigator_client(client, investigator_1):
    app.dependency_overrides[get_current_user] = lambda: investigator_1
    return client
