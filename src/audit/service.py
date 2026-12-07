import hashlib
import json
import re
import uuid
from datetime import date, datetime, timedelta, timezone
from uuid import UUID
from typing import Any, Literal
from fastapi import HTTPException, status
from sqlalchemy import String, and_, asc, cast, desc, exists, func, not_, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from src.entities.models import AuditChainMetadata, AuditLog, AuditLogArchive, Profile, utc_now

HASH_FORMAT_VERSION = "sha256-v1"
GENESIS_PREV_HASH = "0" * 64
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TRUST_NOTE = (
    "Hash chaining detects post-hoc tampering, deletion, or insertion within chained records. "
    "Because a privileged database superuser could rewrite the entire chain, compare against an "
    "externally saved trusted checkpoint to detect full-chain rewrites."
)


def canonical_json_details(details: Any) -> str:
    """Deterministic JSON serialization matching PostgreSQL public.canonical_jsonb(JSONB)."""
    return json.dumps(
        details if details is not None else {},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _format_hash_timestamp(created_at: datetime) -> str:
    utc_dt = (
        created_at.astimezone(timezone.utc).replace(tzinfo=None)
        if created_at.tzinfo is not None
        else created_at
    )
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")


def compute_audit_entry_hash(
    *,
    sequence_number: int,
    prev_hash: str,
    log_id: UUID,
    actor_id: UUID | None,
    action: str,
    entity_type: str,
    entity_id: UUID | None,
    created_at: datetime,
    details: dict[str, Any] | None,
) -> str:
    """Compute the deterministic sha256-v1 hash for an audit log entry."""
    payload = "|".join(
        [
            "v1",
            str(sequence_number),
            prev_hash,
            str(log_id).lower(),
            str(actor_id).lower() if actor_id is not None else "",
            action,
            entity_type,
            str(entity_id).lower() if entity_id is not None else "",
            _format_hash_timestamp(created_at),
            canonical_json_details(details),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _has_pg_audit_chaining(db: Session) -> bool:
    if db.bind and db.bind.dialect.name == "postgresql":
        try:
            return bool(
                db.execute(
                    text("SELECT 1 FROM pg_proc WHERE proname = 'canonical_jsonb'")
                ).scalar()
            )
        except Exception:
            return False
    return False


def record_audit(
    db: Session,
    actor_id: UUID | None,
    action: str,
    entity_type: str,
    entity_id: UUID | None = None,
    details: dict[str, Any] | None = None,
    *,
    _system_authorized: bool = False,
) -> AuditLog:
    """
    Centralized audit logging helper.
    Inserts an immutable audit log record. Does not commit, so that the
    surrounding transaction can commit business changes and audit logs atomically.
    Direct creation of privileged custody/recovery audit events is restricted.
    On PostgreSQL with Migration 008 applied, sequence_number, prev_hash, entry_hash,
    and created_at are assigned exclusively by the database BEFORE INSERT trigger.
    """
    action_upper = action.upper()
    if action_upper in (
        "CUSTODY_TRANSFER",
        "INITIAL_CUSTODY_RECORDED",
        "EVIDENCE_RECOVERED",
        "EVIDENCE_ARCHIVE_INITIALIZED",
    ) and not _system_authorized:
        raise ValueError(
            f"Direct insertion of {action_upper} audit events is prohibited. "
            "Privileged custody and recovery audit logs must be generated through their authorized procedures."
        )

    entity_type_upper = entity_type.upper()
    normalized_details = details if details is not None else {}

    if _has_pg_audit_chaining(db):
        audit_entry = AuditLog(
            actor_id=actor_id,
            action=action_upper,
            entity_type=entity_type_upper,
            entity_id=entity_id,
            details=normalized_details,
        )
    else:
        # SQLite / non-trigger fallback: compute hash chain deterministically in Python
        log_id = uuid.uuid4()
        created_at = utc_now()
        last_row = db.execute(
            select(AuditLog.sequence_number, AuditLog.entry_hash)
            .where(AuditLog.sequence_number.is_not(None))
            .order_by(desc(AuditLog.sequence_number))
            .limit(1)
        ).first()
        if last_row is None:
            next_seq = 1
            prev_hash = GENESIS_PREV_HASH
        else:
            next_seq = int(last_row[0]) + 1
            prev_hash = str(last_row[1])
        entry_hash = compute_audit_entry_hash(
            sequence_number=next_seq,
            prev_hash=prev_hash,
            log_id=log_id,
            actor_id=actor_id,
            action=action_upper,
            entity_type=entity_type_upper,
            entity_id=entity_id,
            created_at=created_at,
            details=normalized_details,
        )
        audit_entry = AuditLog(
            id=log_id,
            actor_id=actor_id,
            action=action_upper,
            entity_type=entity_type_upper,
            entity_id=entity_id,
            details=normalized_details,
            created_at=created_at,
            sequence_number=next_seq,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    db.add(audit_entry)
    db.flush()
    return audit_entry


_INVESTIGATOR_HIDDEN_DETAIL_KEYS = {"session_id"}
_USER_ID_DETAIL_KEYS = (
    "from_custodian",
    "to_custodian",
    "collected_by",
    "transferred_by",
    "investigator_id",
    "target_user_id",
    "user_id",
    "recovered_by",
    "initial_custodian_id",
    "collector_id",
    "registered_by",
)


def _sanitize_details_for_investigator(details: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(details, dict):
        return {}
    return {k: v for k, v in details.items() if k not in _INVESTIGATOR_HIDDEN_DETAIL_KEYS}


def _collect_detail_user_uuids(details: dict[str, Any] | None) -> list[UUID]:
    if not isinstance(details, dict):
        return []
    found: list[UUID] = []
    for key in _USER_ID_DETAIL_KEYS:
        raw = details.get(key)
        if isinstance(raw, str) and raw.strip():
            try:
                found.append(UUID(raw.strip()))
            except ValueError:
                continue
    return found


_ACTION_LABELS: dict[str, str] = {
    "USER_LOGIN": "User Signed In",
    "USER_LOGOUT": "User Signed Out",
    "PASSWORD_CHANGED": "Password Changed",
    "ACCOUNT_SETUP_COMPLETED": "Account Setup Completed",
    "ACCOUNT_ACTIVATED": "Account Activated",
    "MFA_ENROLLED": "MFA Enrolled",
    "MFA_VERIFIED": "MFA Verified",
    "MFA_RESET": "MFA Reset",
    "CASE_CREATED": "Case Created",
    "CASE_UPDATED": "Case Updated",
    "CASE_STATUS_CHANGED": "Case Status Changed",
    "CASE_ARCHIVED": "Case Archived",
    "CASE_UNARCHIVED": "Case Unarchived",
    "INVESTIGATOR_ASSIGNED": "Investigator Assigned",
    "INVESTIGATOR_UNASSIGNED": "Investigator Unassigned",
    "CASE_NOTE_ADDED": "Case Note Added",
    "EVIDENCE_REGISTERED": "Evidence Registered",
    "EVIDENCE_PREVIEWED": "Evidence Previewed",
    "EVIDENCE_DOWNLOADED": "Evidence Downloaded",
    "EVIDENCE_VERIFIED_STORED": "Evidence Verified (Stored)",
    "EVIDENCE_VERIFIED_UPLOAD": "Evidence Verified (Upload)",
    "EVIDENCE_INTEGRITY_MISMATCH": "Evidence Integrity Mismatch",
    "EVIDENCE_VERIFICATION_FAILED": "Evidence Verification Failed",
    "EVIDENCE_ACCESS_FAILED": "Evidence Access Failed",
    "EVIDENCE_FORENSIC_EXAMINATION_DOWNLOAD": "Forensic Examination Download",
    "EVIDENCE_ARCHIVE_INITIALIZED": "Protected Archive Initialized",
    "EVIDENCE_RECOVERED": "Evidence Recovered",
    "EVIDENCE_RECOVERY_FAILED": "Evidence Recovery Failed",
    "INITIAL_CUSTODY_RECORDED": "Initial Custody Recorded",
    "CUSTODY_TRANSFER": "Custody Transferred",
    "USER_INVITED": "User Invited",
    "INVITATION_RESENT": "Invitation Resent",
    "USER_CREATED": "User Created",
    "USER_UPDATED": "User Updated",
    "USER_STATUS_CHANGED": "User Status Changed",
    "PROFILE_UPDATED": "Profile Updated",
    "REPORT_GENERATED": "Case Report Generated",
    "BULK_REPORT_GENERATED": "Bulk Case Reports Generated",
    "AUDIT_LOGS_ARCHIVED": "Audit Logs Archived",
    "AUDIT_REPORT_GENERATED": "Audit Report Generated",
}


def format_action_label(action: str) -> str:
    if action in _ACTION_LABELS:
        return _ACTION_LABELS[action]
    return " ".join(w.capitalize() for w in action.split("_") if w)


def _normalize_utc_naive(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _build_category_filter(category: str):
    cat = category.strip().lower()
    sec_cond = or_(
        AuditLog.action.ilike("%LOGIN%"),
        AuditLog.action.ilike("%LOGOUT%"),
        AuditLog.action.ilike("%PASSWORD%"),
        AuditLog.action.ilike("%SETUP%"),
        AuditLog.action.ilike("%MFA%"),
        AuditLog.action.ilike("%ACTIVATED%"),
        func.upper(AuditLog.entity_type) == "AUTH",
    )
    verif_cond = AuditLog.action.ilike("%VERIF%")
    custody_cond = AuditLog.action.ilike("%CUSTODY%")
    evidence_cond = AuditLog.action.ilike("%EVIDENCE%")
    case_cond = or_(
        AuditLog.action.ilike("%CASE%"),
        AuditLog.action.ilike("%INVESTIGATOR%"),
    )
    user_cond = or_(
        AuditLog.action.ilike("%USER%"),
        AuditLog.action.ilike("%PROFILE%"),
        AuditLog.action.ilike("%INVITATION%"),
    )

    if cat == "security":
        return sec_cond
    if cat == "verification":
        return and_(not_(sec_cond), verif_cond)
    if cat == "custody":
        return and_(not_(sec_cond), not_(verif_cond), custody_cond)
    if cat == "evidence":
        return and_(not_(sec_cond), not_(verif_cond), not_(custody_cond), evidence_cond)
    if cat == "case":
        return and_(
            not_(sec_cond),
            not_(verif_cond),
            not_(custody_cond),
            not_(evidence_cond),
            case_cond,
        )
    if cat == "user":
        return and_(
            not_(sec_cond),
            not_(verif_cond),
            not_(custody_cond),
            not_(evidence_cond),
            not_(case_cond),
            user_cond,
        )
    return None


def list_audit_logs(
    db: Session,
    current_user: dict | None = None,
    actor_id: UUID | None = None,
    action: str | None = None,
    entity_type: str | None = None,
    entity_id: UUID | None = None,
    category: str | None = None,
    search: str | None = None,
    archive_scope: Literal["recent", "archived", "all"] = "recent",
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    sort_order: Literal["desc", "asc"] = "desc",
    skip: int = 0,
    limit: int = 50,
) -> tuple[int, list[dict]]:
    """
    Retrieves filtered audit logs with actor information.
    - Administrators may query system-wide logs or filter by any actor_id.
    - Non-administrators (Investigators) are strictly scoped to their own actor_id
      at the SQL query level before counting or pagination, and receive 403 if they
      request another user's actor_id.
    """
    is_admin = current_user is None or current_user.get("role") == "administrator"
    effective_actor_id = actor_id

    if not is_admin:
        auth_user_id = current_user["id"]
        if actor_id is not None and actor_id != auth_user_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Investigators may only view their own activity logs.",
            )
        effective_actor_id = auth_user_id

    query = (
        select(
            AuditLog.id,
            AuditLog.actor_id,
            Profile.full_name.label("actor_name"),
            AuditLog.action,
            AuditLog.entity_type,
            AuditLog.entity_id,
            AuditLog.details,
            AuditLog.created_at,
            AuditLog.sequence_number,
            AuditLog.prev_hash,
            AuditLog.entry_hash,
        )
        .outerjoin(Profile, AuditLog.actor_id == Profile.id)
    )

    if effective_actor_id is not None:
        query = query.where(AuditLog.actor_id == effective_actor_id)
    if action:
        query = query.where(AuditLog.action == action.upper())
    if entity_type:
        query = query.where(AuditLog.entity_type == entity_type.upper())
    if entity_id:
        query = query.where(AuditLog.entity_id == entity_id)
    if category:
        cat_filter = _build_category_filter(category)
        if cat_filter is not None:
            query = query.where(cat_filter)
    is_archived_expr = exists(
        select(1).where(AuditLogArchive.audit_log_id == AuditLog.id)
    )
    if archive_scope == "recent":
        query = query.where(~is_archived_expr)
    elif archive_scope == "archived":
        query = query.where(is_archived_expr)
    if start_date:
        query = query.where(AuditLog.created_at >= _normalize_utc_naive(start_date))
    if end_date:
        query = query.where(AuditLog.created_at <= _normalize_utc_naive(end_date))
    if search and search.strip():
        q = search.strip()
        pattern = f"%{q}%"
        q_lower = q.lower()
        matching_actions = [
            act_key
            for act_key, act_label in _ACTION_LABELS.items()
            if q_lower in act_label.lower()
        ]
        search_conditions = [
            AuditLog.action.ilike(pattern),
            AuditLog.entity_type.ilike(pattern),
            cast(AuditLog.id, String).ilike(pattern),
            cast(AuditLog.entity_id, String).ilike(pattern),
            Profile.full_name.ilike(pattern),
            cast(AuditLog.details, String).ilike(pattern),
        ]
        if matching_actions:
            search_conditions.append(AuditLog.action.in_(matching_actions))
        query = query.where(or_(*search_conditions))

    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total = db.scalar(count_query) or 0

    # Paginate with deterministic timestamp + sequence + id ordering
    if sort_order == "asc":
        order_clauses = (
            asc(AuditLog.created_at),
            asc(AuditLog.sequence_number),
            asc(AuditLog.id),
        )
    else:
        order_clauses = (
            desc(AuditLog.created_at),
            desc(AuditLog.sequence_number),
            desc(AuditLog.id),
        )
    paged_query = query.order_by(*order_clauses).offset(skip).limit(limit)
    rows = db.execute(paged_query).mappings().all()

    # Resolve user names only for explicit user-ID fields present in authorized rows
    referenced_user_ids: set[UUID] = set()
    for r in rows:
        referenced_user_ids.update(_collect_detail_user_uuids(r.get("details")))

    user_name_map: dict[str, str] = {}
    if referenced_user_ids:
        profile_rows = db.execute(
            select(Profile.id, Profile.full_name).where(Profile.id.in_(referenced_user_ids))
        ).all()
        user_name_map = {str(pid): full_name for pid, full_name in profile_rows}

    items = []
    for r in rows:
        item = dict(r)
        raw_details = item.get("details")
        if not is_admin:
            raw_details = _sanitize_details_for_investigator(raw_details)
            item["details"] = raw_details
        row_uuids = _collect_detail_user_uuids(raw_details)
        item["resolved_users"] = {
            str(uid): user_name_map[str(uid)]
            for uid in row_uuids
            if str(uid) in user_name_map
        }
        items.append(item)
    return total, items


def archive_audit_logs(
    db: Session,
    cutoff_date: date,
    current_admin: dict,
) -> dict[str, Any]:
    """
    Marks all unarchived audit_logs strictly before cutoff_date (00:00:00 UTC) as
    archived by inserting metadata rows into public.audit_log_archives.
    Original audit_logs rows, SHA-256 hashes, sequences, and timestamps are untouched.
    """
    cutoff_at = datetime(cutoff_date.year, cutoff_date.month, cutoff_date.day, 0, 0, 0)
    is_archived_expr = exists(
        select(1).where(AuditLogArchive.audit_log_id == AuditLog.id)
    )
    target_ids = db.execute(
        select(AuditLog.id)
        .where(AuditLog.created_at < cutoff_at, ~is_archived_expr)
        .order_by(asc(AuditLog.created_at), asc(AuditLog.id))
    ).scalars().all()

    if not target_ids:
        return {
            "archived_count": 0,
            "cutoff_date": cutoff_date,
            "cutoff_at": cutoff_at,
            "audit_event_id": None,
            "message": f"No unarchived audit records found before {cutoff_date.isoformat()}.",
        }

    now = utc_now()
    dialect_name = db.bind.dialect.name if db.bind is not None else ""
    if dialect_name == "postgresql":
        rows_to_insert = [
            {
                "audit_log_id": log_id,
                "archived_at": now,
                "archived_by": current_admin["id"],
                "cutoff_at": cutoff_at,
            }
            for log_id in target_ids
        ]
        stmt = (
            pg_insert(AuditLogArchive)
            .values(rows_to_insert)
            .on_conflict_do_nothing(index_elements=["audit_log_id"])
            .returning(AuditLogArchive.audit_log_id)
        )
        inserted_ids = db.execute(stmt).scalars().all()
        archived_count = len(inserted_ids)
    else:
        for log_id in target_ids:
            db.add(
                AuditLogArchive(
                    audit_log_id=log_id,
                    archived_at=now,
                    archived_by=current_admin["id"],
                    cutoff_at=cutoff_at,
                )
            )
        db.flush()
        archived_count = len(target_ids)

    if archived_count == 0:
        db.rollback()
        return {
            "archived_count": 0,
            "cutoff_date": cutoff_date,
            "cutoff_at": cutoff_at,
            "audit_event_id": None,
            "message": f"No unarchived audit records found before {cutoff_date.isoformat()}.",
        }

    # Recorded AFTER inserting archive metadata so this event itself is never auto-archived
    audit_entry = record_audit(
        db=db,
        actor_id=current_admin["id"],
        action="AUDIT_LOGS_ARCHIVED",
        entity_type="AUDIT",
        entity_id=None,
        details={
            "cutoff_date": cutoff_date.isoformat(),
            "cutoff_at_utc": cutoff_at.isoformat(),
            "archived_count": archived_count,
        },
    )
    db.commit()

    return {
        "archived_count": archived_count,
        "cutoff_date": cutoff_date,
        "cutoff_at": cutoff_at,
        "audit_event_id": audit_entry.id,
        "message": f"Archived {archived_count} audit record(s) created before {cutoff_date.isoformat()}.",
    }


def verify_audit_log_chain(
    db: Session,
    *,
    checkpoint_sequence: int | None = None,
    checkpoint_hash: str | None = None,
) -> dict[str, Any]:
    """
    Read-only cryptographic verification of the public.audit_logs SHA-256 hash chain.
    - Separates pre-migration legacy unchained records (all chain fields NULL) from chained records.
    - Detects modified fields, missing/deleted middle rows, invalid/partial hash fields,
      unexpected unchained entries created after the chain boundary, and checkpoint mismatches/truncation.
    """
    if (checkpoint_sequence is None) != (checkpoint_hash is None):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Both checkpoint_sequence and checkpoint_hash must be provided together.",
        )

    normalized_cp_hash = checkpoint_hash.strip().lower() if checkpoint_hash else None
    if normalized_cp_hash is not None and not _HEX64_RE.match(normalized_cp_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="checkpoint_hash must be a valid 64-character lowercase hexadecimal SHA-256 digest.",
        )

    verified_at = utc_now()
    try:
        all_rows = db.execute(
            select(AuditLog).order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        ).scalars().all()
        chain_meta = db.get(AuditChainMetadata, 1)
    except Exception:
        return {
            "status": "verification_error",
            "hash_version": HASH_FORMAT_VERSION,
            "total_records": 0,
            "legacy_unchained_count": 0,
            "legacy_unchained_baseline": None,
            "chained_count": 0,
            "verified_count": 0,
            "latest_sequence": None,
            "head_hash": None,
            "verified_at": verified_at,
            "checkpoint": None,
            "checkpoint_status": "not_provided",
            "first_failure": {
                "sequence_number": None,
                "log_id": None,
                "reason": "verification_query_failed",
                "detail": "Unable to read audit log records for integrity verification.",
            },
            "trust_note": _TRUST_NOTE,
        }

    legacy_baseline = int(chain_meta.legacy_unchained_baseline) if chain_meta is not None else None
    total_records = len(all_rows)
    unchained_rows: list[AuditLog] = []
    chained_rows: list[AuditLog] = []
    for row in all_rows:
        if row.sequence_number is None and row.prev_hash is None and row.entry_hash is None:
            unchained_rows.append(row)
        else:
            chained_rows.append(row)

    # Sort chained rows by sequence_number ascending (NULLs last if partial/corrupted)
    chained_rows.sort(
        key=lambda r: (r.sequence_number is None, r.sequence_number if r.sequence_number is not None else 0, r.created_at)
    )

    if not chained_rows:
        cp_status = "not_provided"
        overall_status = "uninitialized"
        first_failure = None
        if legacy_baseline is not None and len(unchained_rows) != legacy_baseline:
            overall_status = "tampered"
            if len(unchained_rows) > legacy_baseline:
                first_failure = {
                    "sequence_number": None,
                    "log_id": unchained_rows[-1].id if unchained_rows else None,
                    "reason": "unexpected_unchained_record",
                    "detail": (
                        f"Found {len(unchained_rows)} unchained audit records, exceeding the recorded "
                        f"migration baseline of {legacy_baseline}."
                    ),
                }
            else:
                first_failure = {
                    "sequence_number": None,
                    "log_id": None,
                    "reason": "missing_legacy_records",
                    "detail": (
                        f"Found {len(unchained_rows)} legacy unchained audit records, below the recorded "
                        f"migration baseline of {legacy_baseline}."
                    ),
                }
        elif checkpoint_sequence is not None:
            cp_status = "truncated_tail"
            overall_status = "tampered"
            first_failure = {
                "sequence_number": checkpoint_sequence,
                "log_id": None,
                "reason": "checkpoint_truncated_tail",
                "detail": f"Trusted checkpoint expects sequence #{checkpoint_sequence}, but no chained audit records exist.",
            }
        return {
            "status": overall_status,
            "hash_version": HASH_FORMAT_VERSION,
            "total_records": total_records,
            "legacy_unchained_count": len(unchained_rows),
            "legacy_unchained_baseline": legacy_baseline,
            "chained_count": 0,
            "verified_count": 0,
            "latest_sequence": None,
            "head_hash": None,
            "verified_at": verified_at,
            "checkpoint": None,
            "checkpoint_status": cp_status,
            "first_failure": first_failure,
            "trust_note": _TRUST_NOTE,
        }

    first_failure: dict[str, Any] | None = None
    verified_count = 0
    expected_seq = 1
    expected_prev = GENESIS_PREV_HASH
    hash_by_seq: dict[int, str] = {}

    # Validate legacy unchained boundary against recorded migration baseline (preferred over timestamp-only)
    legacy_unchained_count = len(unchained_rows)
    if legacy_baseline is not None:
        if legacy_unchained_count > legacy_baseline:
            first_failure = {
                "sequence_number": None,
                "log_id": unchained_rows[-1].id if unchained_rows else None,
                "reason": "unexpected_unchained_record",
                "detail": (
                    f"Found {legacy_unchained_count} unchained audit records, exceeding the recorded "
                    f"migration baseline of {legacy_baseline}."
                ),
            }
        elif legacy_unchained_count < legacy_baseline:
            first_failure = {
                "sequence_number": None,
                "log_id": None,
                "reason": "missing_legacy_records",
                "detail": (
                    f"Found {legacy_unchained_count} legacy unchained audit records, below the recorded "
                    f"migration baseline of {legacy_baseline}."
                ),
            }
    else:
        # Fallback when audit_chain_metadata row is not present (e.g. legacy test fixtures)
        chain_boundary_at = chained_rows[0].created_at
        legacy_unchained_count = 0
        for urow in unchained_rows:
            if urow.created_at > chain_boundary_at:
                if first_failure is None:
                    first_failure = {
                        "sequence_number": None,
                        "log_id": urow.id,
                        "reason": "unexpected_unchained_record",
                        "detail": "An unchained audit record exists after the hash-chain boundary timestamp.",
                    }
            else:
                legacy_unchained_count += 1

    # Walk chained rows sequentially
    for row in chained_rows:
        if (
            row.sequence_number is None
            or row.prev_hash is None
            or row.entry_hash is None
            or not _HEX64_RE.match(row.prev_hash)
            or not _HEX64_RE.match(row.entry_hash)
        ):
            if first_failure is None:
                first_failure = {
                    "sequence_number": row.sequence_number,
                    "log_id": row.id,
                    "reason": "invalid_chain_fields",
                    "detail": "Chained audit record has missing or malformed sequence_number, prev_hash, or entry_hash.",
                }
            continue

        if row.sequence_number != expected_seq:
            if first_failure is None:
                first_failure = {
                    "sequence_number": expected_seq,
                    "log_id": row.id,
                    "reason": "sequence_gap_or_mismatch",
                    "detail": f"Expected sequence #{expected_seq}, but found #{row.sequence_number}.",
                }
            expected_seq = row.sequence_number + 1
            expected_prev = row.entry_hash
            hash_by_seq[row.sequence_number] = row.entry_hash
            continue

        if row.prev_hash != expected_prev:
            if first_failure is None:
                first_failure = {
                    "sequence_number": row.sequence_number,
                    "log_id": row.id,
                    "reason": "prev_hash_mismatch",
                    "detail": f"Record #{row.sequence_number} prev_hash does not match the preceding entry_hash.",
                }

        recomputed = compute_audit_entry_hash(
            sequence_number=row.sequence_number,
            prev_hash=row.prev_hash,
            log_id=row.id,
            actor_id=row.actor_id,
            action=row.action,
            entity_type=row.entity_type,
            entity_id=row.entity_id,
            created_at=row.created_at,
            details=row.details,
        )
        if row.entry_hash != recomputed:
            if first_failure is None:
                first_failure = {
                    "sequence_number": row.sequence_number,
                    "log_id": row.id,
                    "reason": "entry_hash_mismatch",
                    "detail": f"Record #{row.sequence_number} content hash does not match stored entry_hash (record modified).",
                }
        elif row.prev_hash == expected_prev and first_failure is None:
            verified_count += 1

        hash_by_seq[row.sequence_number] = row.entry_hash
        expected_seq += 1
        expected_prev = row.entry_hash

    last_row = chained_rows[-1]
    latest_sequence = last_row.sequence_number
    head_hash = last_row.entry_hash

    # Checkpoint comparison
    cp_status = "not_provided"
    if checkpoint_sequence is not None and normalized_cp_hash is not None:
        if latest_sequence is None or latest_sequence < checkpoint_sequence:
            cp_status = "truncated_tail"
            if first_failure is None:
                first_failure = {
                    "sequence_number": checkpoint_sequence,
                    "log_id": None,
                    "reason": "checkpoint_truncated_tail",
                    "detail": f"Chain head (#{latest_sequence}) is behind trusted checkpoint (#{checkpoint_sequence}); tail entries may have been deleted.",
                }
        elif hash_by_seq.get(checkpoint_sequence) != normalized_cp_hash:
            cp_status = "hash_mismatch"
            if first_failure is None:
                first_failure = {
                    "sequence_number": checkpoint_sequence,
                    "log_id": None,
                    "reason": "checkpoint_hash_mismatch",
                    "detail": f"Stored hash at sequence #{checkpoint_sequence} does not match the trusted checkpoint hash.",
                }
        else:
            cp_status = "matched"

    overall_status = "valid" if first_failure is None else "tampered"
    checkpoint_obj = (
        {
            "sequence_number": latest_sequence,
            "head_hash": head_hash,
            "verified_at": verified_at,
            "hash_version": HASH_FORMAT_VERSION,
        }
        if latest_sequence is not None and head_hash is not None
        else None
    )

    return {
        "status": overall_status,
        "hash_version": HASH_FORMAT_VERSION,
        "total_records": total_records,
        "legacy_unchained_count": legacy_unchained_count,
        "legacy_unchained_baseline": legacy_baseline,
        "chained_count": len(chained_rows),
        "verified_count": verified_count,
        "latest_sequence": latest_sequence,
        "head_hash": head_hash,
        "verified_at": verified_at,
        "checkpoint": checkpoint_obj,
        "checkpoint_status": cp_status,
        "first_failure": first_failure,
        "trust_note": _TRUST_NOTE,
    }
