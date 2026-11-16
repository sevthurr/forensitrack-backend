from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Column,
    String,
    Text,
    Boolean,
    DateTime,
    ForeignKey,
    BigInteger,
    JSON,
    Table,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import relationship

from src.database.core import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Profile(Base):
    __tablename__ = "profiles"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    full_name = Column(Text, nullable=False)
    role = Column(Text, nullable=False, default="investigator")
    is_active = Column(Boolean, nullable=False, default=True)
    onboarding_status = Column(Text, nullable=False, default="invited")
    invited_at = Column(DateTime, nullable=True)
    password_set_at = Column(DateTime, nullable=True)
    onboarding_completed_at = Column(DateTime, nullable=True)
    tokens_revoked_before = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)
    updated_at = Column(DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    created_cases = relationship("Case", back_populates="creator", foreign_keys="Case.created_by")
    assigned_cases = relationship("CaseAssignment", back_populates="investigator", foreign_keys="CaseAssignment.investigator_id")
    notes = relationship("CaseNote", back_populates="author", foreign_keys="CaseNote.author_id")


class Case(Base):
    __tablename__ = "cases"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_number = Column(Text, unique=True, nullable=False, index=True)
    title = Column(Text, nullable=False)
    description = Column(Text, nullable=True)
    status = Column(Text, nullable=False, default="open", index=True)
    created_by = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    created_at = Column(DateTime, nullable=False, default=utc_now)
    updated_at = Column(DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    creator = relationship("Profile", back_populates="created_cases", foreign_keys=[created_by])
    assignments = relationship("CaseAssignment", back_populates="case", cascade="all, delete-orphan")
    evidence_items = relationship("Evidence", back_populates="case", cascade="all, delete-orphan")
    notes = relationship("CaseNote", back_populates="case", cascade="all, delete-orphan")

    @property
    def investigator_id(self) -> uuid.UUID | None:
        return self.assignments[0].investigator_id if self.assignments else None


class CaseAssignment(Base):
    __tablename__ = "case_assignments"

    case_id = Column(PG_UUID(as_uuid=True), ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True)
    investigator_id = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id", ondelete="CASCADE"), primary_key=True, index=True)
    assigned_by = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    assigned_at = Column(DateTime, nullable=False, default=utc_now)

    # Relationships
    case = relationship("Case", back_populates="assignments")
    investigator = relationship("Profile", foreign_keys=[investigator_id], back_populates="assigned_cases")
    assigner = relationship("Profile", foreign_keys=[assigned_by])


class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_number = Column(Text, unique=True, nullable=False, index=True)
    case_id = Column(PG_UUID(as_uuid=True), ForeignKey("cases.id"), nullable=False, index=True)
    original_filename = Column(Text, nullable=False)
    file_type = Column(Text, nullable=True)
    file_size = Column(BigInteger, nullable=False)
    storage_path = Column(Text, unique=True, nullable=False)
    sha256_hash = Column(Text, nullable=False)
    source_description = Column(Text, nullable=True)
    collected_by = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    collected_at = Column(DateTime, nullable=False)
    registered_by = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    current_custodian = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    created_at = Column(DateTime, nullable=False, default=utc_now)

    # Relationships
    case = relationship("Case", back_populates="evidence_items")
    collector = relationship("Profile", foreign_keys=[collected_by])
    registrant = relationship("Profile", foreign_keys=[registered_by])
    custodian = relationship("Profile", foreign_keys=[current_custodian])
    custody_transfers = relationship("CustodyTransfer", back_populates="evidence", cascade="all, delete-orphan")
    verifications = relationship("VerificationHistory", back_populates="evidence", cascade="all, delete-orphan")


class CustodyTransfer(Base):
    __tablename__ = "custody_transfers"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(PG_UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False)
    from_custodian = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    to_custodian = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    transfer_reason = Column(Text, nullable=False)
    transferred_by = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    transferred_at = Column(DateTime, nullable=False, default=utc_now)

    # Relationships
    evidence = relationship("Evidence", back_populates="custody_transfers")
    previous_custodian = relationship("Profile", foreign_keys=[from_custodian])
    new_custodian = relationship("Profile", foreign_keys=[to_custodian])
    transferring_user = relationship("Profile", foreign_keys=[transferred_by])


class VerificationHistory(Base):
    __tablename__ = "verification_history"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    evidence_id = Column(PG_UUID(as_uuid=True), ForeignKey("evidence.id"), nullable=False)
    verification_method = Column(Text, nullable=False)  # 'stored_file' or 'uploaded_file'
    computed_hash = Column(Text, nullable=False)
    is_match = Column(Boolean, nullable=False)
    verified_by = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    verified_at = Column(DateTime, nullable=False, default=utc_now)

    # Relationships
    evidence = relationship("Evidence", back_populates="verifications")
    verifier = relationship("Profile", foreign_keys=[verified_by])


class CaseNote(Base):
    __tablename__ = "case_notes"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    case_id = Column(PG_UUID(as_uuid=True), ForeignKey("cases.id"), nullable=False, index=True)
    author_id = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime, nullable=False, default=utc_now)

    # Relationships
    case = relationship("Case", back_populates="notes")
    author = relationship("Profile", foreign_keys=[author_id], back_populates="notes")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(PG_UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    actor_id = Column(PG_UUID(as_uuid=True), ForeignKey("profiles.id"), nullable=True)
    action = Column(Text, nullable=False, index=True)
    entity_type = Column(Text, nullable=False, index=True)
    entity_id = Column(PG_UUID(as_uuid=True), nullable=True)
    details = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, nullable=False, default=utc_now, index=True)

    # Relationships
    actor = relationship("Profile", foreign_keys=[actor_id])
