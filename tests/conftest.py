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


@pytest.fixture
def admin_client(client, admin_user):
    app.dependency_overrides[get_current_user] = lambda: admin_user
    return client


@pytest.fixture
def investigator_client(client, investigator_1):
    app.dependency_overrides[get_current_user] = lambda: investigator_1
    return client
