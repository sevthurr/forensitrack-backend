import uuid
from datetime import datetime, timezone
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from src.database.core import engine


@pytest.fixture(scope="module")
def pg_test_env():
    """
    Sets up an isolated, dedicated PostgreSQL schema with tables, triggers,
    procedures, and an actual dedicated restricted application role mirroring
    Migration 001. Cleans up completely on teardown without modifying live production data.
    """
    if engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL integration tests require a PostgreSQL database connection.")

    suffix = uuid.uuid4().hex[:8]
    schema_name = f"test_int_{suffix}"
    app_role_name = f"test_app_{suffix}"

    with engine.connect() as conn:
        can_create = conn.execute(
            text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user;")
        ).scalar()
        if not can_create:
            pytest.skip("PostgreSQL integration tests require a connection user with CREATEROLE privilege to provision isolated test environments.")

        # 1. Create dedicated restricted role and grant membership to connection user (postgres)
        conn.execute(text(f"CREATE ROLE {app_role_name} WITH NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;"))
        conn.execute(text(f"GRANT {app_role_name} TO postgres;"))
        conn.commit()

        # 2. Create isolated test schema
        conn.execute(text(f"CREATE SCHEMA {schema_name};"))
        conn.commit()

        # 3. Create tables owned by postgres
        conn.execute(text(f"SET search_path TO {schema_name}, public;"))

        conn.execute(text(f"""
            CREATE TABLE {schema_name}.profiles (
                id UUID PRIMARY KEY,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('administrator', 'investigator')),
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT clock_timestamp(),
                updated_at TIMESTAMP WITHOUT TIME ZONE DEFAULT clock_timestamp()
            );

            CREATE TABLE {schema_name}.cases (
                id UUID PRIMARY KEY,
                case_number TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                created_by UUID REFERENCES {schema_name}.profiles(id),
                created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT clock_timestamp()
            );

            CREATE TABLE {schema_name}.case_assignments (
                id UUID PRIMARY KEY,
                case_id UUID REFERENCES {schema_name}.cases(id) ON DELETE CASCADE,
                investigator_id UUID REFERENCES {schema_name}.profiles(id),
                assigned_by UUID REFERENCES {schema_name}.profiles(id),
                assigned_at TIMESTAMP WITHOUT TIME ZONE DEFAULT clock_timestamp(),
                UNIQUE (case_id, investigator_id)
            );

            CREATE TABLE {schema_name}.evidence (
                id UUID PRIMARY KEY,
                evidence_number TEXT UNIQUE NOT NULL,
                case_id UUID REFERENCES {schema_name}.cases(id),
                original_filename TEXT NOT NULL,
                file_type TEXT,
                file_size BIGINT NOT NULL,
                storage_path TEXT UNIQUE NOT NULL,
                sha256_hash TEXT NOT NULL,
                source_description TEXT,
                collected_by UUID REFERENCES {schema_name}.profiles(id),
                collected_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
                registered_by UUID REFERENCES {schema_name}.profiles(id),
                current_custodian UUID REFERENCES {schema_name}.profiles(id),
                created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT clock_timestamp()
            );

            CREATE TABLE {schema_name}.custody_transfers (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                evidence_id UUID REFERENCES {schema_name}.evidence(id),
                from_custodian UUID REFERENCES {schema_name}.profiles(id),
                to_custodian UUID REFERENCES {schema_name}.profiles(id),
                transfer_reason TEXT NOT NULL,
                transferred_by UUID REFERENCES {schema_name}.profiles(id),
                transferred_at TIMESTAMP WITHOUT TIME ZONE DEFAULT clock_timestamp()
            );

            CREATE TABLE {schema_name}.audit_logs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                actor_id UUID REFERENCES {schema_name}.profiles(id),
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id UUID NOT NULL,
                details JSONB DEFAULT '{{}}'::jsonb,
                created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT clock_timestamp()
            );
        """))
        conn.commit()

        # 4. Deploy defense-in-depth immutability trigger (owned by postgres)
        conn.execute(text(f"""
            CREATE OR REPLACE FUNCTION {schema_name}.guard_evidence_mutation()
            RETURNS TRIGGER
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = {schema_name}, public, pg_temp
            AS $trig$
            BEGIN
                IF TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'Evidence records are strictly immutable and cannot be deleted';
                END IF;

                IF TG_OP = 'UPDATE' THEN
                    IF OLD.id IS DISTINCT FROM NEW.id OR
                       OLD.evidence_number IS DISTINCT FROM NEW.evidence_number OR
                       OLD.case_id IS DISTINCT FROM NEW.case_id OR
                       OLD.original_filename IS DISTINCT FROM NEW.original_filename OR
                       OLD.file_type IS DISTINCT FROM NEW.file_type OR
                       OLD.file_size IS DISTINCT FROM NEW.file_size OR
                       OLD.storage_path IS DISTINCT FROM NEW.storage_path OR
                       OLD.sha256_hash IS DISTINCT FROM NEW.sha256_hash OR
                       OLD.source_description IS DISTINCT FROM NEW.source_description OR
                       OLD.collected_by IS DISTINCT FROM NEW.collected_by OR
                       OLD.collected_at IS DISTINCT FROM NEW.collected_at OR
                       OLD.registered_by IS DISTINCT FROM NEW.registered_by OR
                       OLD.created_at IS DISTINCT FROM NEW.created_at THEN
                        RAISE EXCEPTION 'Evidence metadata, original file references, and cryptographic hashes are strictly immutable. Only current_custodian may be updated via authorized custody transfer.';
                    END IF;

                    IF OLD.current_custodian IS NOT DISTINCT FROM NEW.current_custodian THEN
                        RAISE EXCEPTION 'New custodian must be different from current custodian';
                    END IF;

                    RETURN NEW;
                END IF;

                RETURN NEW;
            END;
            $trig$;

            CREATE TRIGGER evidence_update_guard
            BEFORE UPDATE OR DELETE ON {schema_name}.evidence
            FOR EACH ROW EXECUTE FUNCTION {schema_name}.guard_evidence_mutation();
        """))
        conn.commit()

        # 4b. Deploy audit log guard trigger (owned by postgres)
        conn.execute(text(f"""
            CREATE OR REPLACE FUNCTION {schema_name}.guard_audit_log_entry()
            RETURNS TRIGGER
            LANGUAGE plpgsql
            SET search_path = {schema_name}, public, pg_temp
            AS $atrig$
            BEGIN
                IF TG_OP = 'UPDATE' OR TG_OP = 'DELETE' THEN
                    RAISE EXCEPTION 'Audit logs are strictly append-only and cannot be updated or deleted';
                END IF;

                IF TG_OP = 'INSERT' AND NEW.action = 'CUSTODY_TRANSFER' THEN
                    IF CURRENT_USER = '{app_role_name}' THEN
                        RAISE EXCEPTION 'Direct insertion of CUSTODY_TRANSFER audit events is prohibited. Custody transfer audit logs must be generated exclusively via {schema_name}.transfer_evidence_custody(...)';
                    END IF;
                END IF;

                RETURN NEW;
            END;
            $atrig$;

            CREATE TRIGGER audit_log_guard
            BEFORE INSERT OR UPDATE OR DELETE ON {schema_name}.audit_logs
            FOR EACH ROW EXECUTE FUNCTION {schema_name}.guard_audit_log_entry();
        """))
        conn.commit()

        # 5. Deploy atomic SECURITY DEFINER transfer procedure (owned by postgres)
        conn.execute(text(f"""
            CREATE OR REPLACE FUNCTION {schema_name}.transfer_evidence_custody(
                p_evidence_id UUID,
                p_to_custodian UUID,
                p_transfer_reason TEXT,
                p_transferred_by UUID,
                p_expected_from_custodian UUID DEFAULT NULL
            )
            RETURNS UUID
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = {schema_name}, public, pg_temp
            AS $proc$
            DECLARE
                v_from_custodian UUID;
                v_case_id UUID;
                v_transfer_id UUID;
                v_to_role TEXT;
                v_to_active BOOLEAN;
                v_actor_role TEXT;
                v_actor_active BOOLEAN;
            BEGIN
                IF p_transfer_reason IS NULL OR trim(p_transfer_reason) = '' THEN
                    RAISE EXCEPTION 'Transfer reason is required';
                END IF;

                -- 1. Row-lock evidence record
                SELECT current_custodian, case_id
                INTO v_from_custodian, v_case_id
                FROM {schema_name}.evidence
                WHERE id = p_evidence_id
                FOR UPDATE;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Evidence item not found';
                END IF;

                -- 2. Validate expected custodian
                IF p_expected_from_custodian IS NOT NULL AND v_from_custodian IS DISTINCT FROM p_expected_from_custodian THEN
                    RAISE EXCEPTION 'Custodian mismatch: specified previous custodian does not match current evidence custodian';
                END IF;

                -- 3. Reject transfer to same custodian
                IF v_from_custodian IS NOT DISTINCT FROM p_to_custodian THEN
                    RAISE EXCEPTION 'New custodian must be different from current custodian';
                END IF;

                -- 4. Validate actor status and role
                SELECT role, is_active
                INTO v_actor_role, v_actor_active
                FROM {schema_name}.profiles
                WHERE id = p_transferred_by;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Transferring actor profile not found';
                END IF;

                IF v_actor_active IS NOT TRUE THEN
                    RAISE EXCEPTION 'Transferring actor account is inactive or deactivated';
                END IF;

                IF v_actor_role = 'administrator' THEN
                    NULL;
                ELSIF v_actor_role = 'investigator' THEN
                    IF p_transferred_by IS DISTINCT FROM v_from_custodian THEN
                        RAISE EXCEPTION 'Investigator actor is not the current custodian of this evidence';
                    END IF;

                    IF NOT EXISTS (
                        SELECT 1 FROM {schema_name}.case_assignments
                        WHERE case_id = v_case_id AND investigator_id = p_transferred_by
                    ) THEN
                        RAISE EXCEPTION 'Investigator actor is not assigned to this investigation case';
                    END IF;
                ELSE
                    RAISE EXCEPTION 'Actor has an invalid or unrecognized role: %', v_actor_role;
                END IF;

                -- 5. Validate target custodian
                SELECT role, is_active
                INTO v_to_role, v_to_active
                FROM {schema_name}.profiles
                WHERE id = p_to_custodian;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Target custodian profile not found';
                END IF;

                IF v_to_active IS NOT TRUE THEN
                    RAISE EXCEPTION 'Target custodian account is inactive or deactivated';
                END IF;

                IF v_to_role = 'investigator' THEN
                    IF NOT EXISTS (
                        SELECT 1 FROM {schema_name}.case_assignments
                        WHERE case_id = v_case_id AND investigator_id = p_to_custodian
                    ) THEN
                        RAISE EXCEPTION 'Target investigator is not assigned to this investigation case';
                    END IF;
                ELSIF v_to_role <> 'administrator' THEN
                    RAISE EXCEPTION 'Target custodian must have role administrator or investigator';
                END IF;

                -- 6. Insert custody transfer record
                INSERT INTO {schema_name}.custody_transfers (
                    evidence_id,
                    from_custodian,
                    to_custodian,
                    transfer_reason,
                    transferred_by,
                    transferred_at
                )
                VALUES (
                    p_evidence_id,
                    v_from_custodian,
                    p_to_custodian,
                    trim(p_transfer_reason),
                    p_transferred_by,
                    clock_timestamp()
                )
                RETURNING id INTO v_transfer_id;

                -- 7. Update current_custodian (allowed via SECURITY DEFINER)
                UPDATE {schema_name}.evidence
                SET current_custodian = p_to_custodian
                WHERE id = p_evidence_id;

                -- 8. Record audit log
                INSERT INTO {schema_name}.audit_logs (
                    actor_id,
                    action,
                    entity_type,
                    entity_id,
                    details,
                    created_at
                )
                VALUES (
                    p_transferred_by,
                    'CUSTODY_TRANSFER',
                    'EVIDENCE',
                    p_evidence_id,
                    jsonb_build_object(
                        'transfer_id', v_transfer_id,
                        'from_custodian', v_from_custodian,
                        'to_custodian', p_to_custodian,
                        'reason', trim(p_transfer_reason)
                    ),
                    clock_timestamp()
                );

                RETURN v_transfer_id;
            END;
            $proc$;
        """))
        conn.commit()

        # 6. Apply Granular Least-Privilege Grants to test_app_role
        conn.execute(text(f"""
            GRANT USAGE ON SCHEMA {schema_name} TO {app_role_name};

            -- evidence: SELECT and INSERT only. NO UPDATE, NO DELETE.
            GRANT SELECT, INSERT ON {schema_name}.evidence TO {app_role_name};

            -- custody_transfers: SELECT only. Direct INSERT, UPDATE, DELETE strictly revoked.
            GRANT SELECT ON {schema_name}.custody_transfers TO {app_role_name};

            -- audit_logs: SELECT, INSERT only (immutable, guarded against forged CUSTODY_TRANSFER)
            GRANT SELECT, INSERT ON {schema_name}.audit_logs TO {app_role_name};

            -- profiles and cases: SELECT, INSERT, UPDATE
            GRANT SELECT, INSERT, UPDATE ON {schema_name}.profiles TO {app_role_name};
            GRANT SELECT, INSERT, UPDATE ON {schema_name}.cases TO {app_role_name};

            -- case_assignments: SELECT, INSERT, DELETE
            GRANT SELECT, INSERT, DELETE ON {schema_name}.case_assignments TO {app_role_name};

            -- procedure execution
            GRANT EXECUTE ON FUNCTION {schema_name}.transfer_evidence_custody(UUID, UUID, TEXT, UUID, UUID) TO {app_role_name};
        """))
        conn.commit()

        # 7. Enable Row Level Security and apply dedicated policies for app_role
        conn.execute(text(f"""
            ALTER TABLE {schema_name}.profiles ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {schema_name}.cases ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {schema_name}.case_assignments ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {schema_name}.evidence ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {schema_name}.custody_transfers ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {schema_name}.audit_logs ENABLE ROW LEVEL SECURITY;

            CREATE POLICY app_profiles_policy ON {schema_name}.profiles FOR ALL TO {app_role_name} USING (true) WITH CHECK (true);
            CREATE POLICY app_cases_policy ON {schema_name}.cases FOR ALL TO {app_role_name} USING (true) WITH CHECK (true);
            CREATE POLICY app_case_assignments_policy ON {schema_name}.case_assignments FOR ALL TO {app_role_name} USING (true) WITH CHECK (true);
            CREATE POLICY app_evidence_select_policy ON {schema_name}.evidence FOR SELECT TO {app_role_name} USING (true);
            CREATE POLICY app_evidence_insert_policy ON {schema_name}.evidence FOR INSERT TO {app_role_name} WITH CHECK (true);
            CREATE POLICY app_custody_transfers_select_policy ON {schema_name}.custody_transfers FOR SELECT TO {app_role_name} USING (true);
            CREATE POLICY app_audit_logs_select_policy ON {schema_name}.audit_logs FOR SELECT TO {app_role_name} USING (true);
            CREATE POLICY app_audit_logs_insert_policy ON {schema_name}.audit_logs FOR INSERT TO {app_role_name} WITH CHECK (true);
        """))
        conn.commit()

    yield {
        "schema": schema_name,
        "app_role": app_role_name,
    }

    # Teardown: Reset role, revoke, drop role and drop schema
    with engine.connect() as conn:
        try:
            conn.execute(text("RESET ROLE;"))

            conn.execute(text(f"DROP SCHEMA IF EXISTS {schema_name} CASCADE;"))
            conn.execute(text(f"REVOKE {app_role_name} FROM postgres;"))
            conn.execute(text(f"DROP ROLE IF EXISTS {app_role_name};"))
            conn.commit()
        except Exception:
            pass


@pytest.fixture(scope="module")
def seed_data(pg_test_env):
    schema = pg_test_env["schema"]
    app_role = pg_test_env["app_role"]

    admin_id = uuid.uuid4()
    inv1_id = uuid.uuid4()
    inv2_id = uuid.uuid4()
    inv3_unassigned_id = uuid.uuid4()
    inactive_id = uuid.uuid4()
    case_id = uuid.uuid4()
    evidence_id = uuid.uuid4()

    with engine.connect() as conn:
        conn.execute(text("RESET ROLE;"))

        conn.execute(text(f"SET search_path TO {schema}, public;"))

        # Seed initial records as table owner
        conn.execute(text(f"""
            INSERT INTO {schema}.profiles (id, full_name, role, is_active) VALUES
            ('{admin_id}', 'Admin PG', 'administrator', true),
            ('{inv1_id}', 'Investigator 1 PG', 'investigator', true),
            ('{inv2_id}', 'Investigator 2 PG', 'investigator', true),
            ('{inv3_unassigned_id}', 'Investigator Unassigned PG', 'investigator', true),
            ('{inactive_id}', 'Deactivated PG', 'investigator', false);
        """))

        conn.execute(text(f"""
            INSERT INTO {schema}.cases (id, case_number, title, created_by) VALUES
            ('{case_id}', 'CASE-PG-001', 'PostgreSQL Privilege Case', '{admin_id}');
        """))

        conn.execute(text(f"""
            INSERT INTO {schema}.case_assignments (id, case_id, investigator_id, assigned_by) VALUES
            ('{uuid.uuid4()}', '{case_id}', '{inv1_id}', '{admin_id}'),
            ('{uuid.uuid4()}', '{case_id}', '{inv2_id}', '{admin_id}');
        """))

        conn.execute(text(f"""
            INSERT INTO {schema}.evidence (
                id, evidence_number, case_id, original_filename, file_type,
                file_size, storage_path, sha256_hash, source_description,
                collected_by, collected_at, registered_by, current_custodian
            ) VALUES (
                '{evidence_id}', 'EV-PG-001', '{case_id}', 'disk_dump.dd', 'application/octet-stream',
                2097152, 'cases/{case_id}/disk_dump.dd', '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
                'Seized hard drive', '{inv1_id}', clock_timestamp(), '{admin_id}', '{inv1_id}'
            );
        """))
        conn.commit()

    return {
        "schema": schema,
        "app_role": app_role,
        "admin_id": admin_id,
        "inv1_id": inv1_id,
        "inv2_id": inv2_id,
        "inv3_unassigned_id": inv3_unassigned_id,
        "inactive_id": inactive_id,
        "case_id": case_id,
        "evidence_id": evidence_id,
    }


def test_pg_direct_update_blocked_by_privileges(seed_data):
    """
    Direct UPDATE on evidence table by the restricted forensitrack_app role
    must be refused by PostgreSQL's privilege system (permission denied for table evidence).
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    evidence_id = seed_data["evidence_id"]
    new_custodian = seed_data["inv2_id"]

    with engine.connect() as conn:
        # Switch to restricted application role
        conn.execute(text(f"SET ROLE {app_role};"))

        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"""
                UPDATE {schema}.evidence
                SET current_custodian = '{new_custodian}'
                WHERE id = '{evidence_id}';
            """))
            conn.commit()

        # Engine refuses statement because UPDATE privilege is not granted
        assert "permission denied for table evidence" in str(exc_info.value).lower()
        conn.rollback()
        conn.execute(text("RESET ROLE;"))



def test_pg_direct_delete_blocked_by_privileges(seed_data):
    """
    Direct DELETE on evidence table by restricted forensitrack_app role
    must be refused by PostgreSQL's privilege system.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    evidence_id = seed_data["evidence_id"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"""
                DELETE FROM {schema}.evidence WHERE id = '{evidence_id}';
            """))
            conn.commit()

        assert "permission denied for table evidence" in str(exc_info.value).lower()
        conn.rollback()
        conn.execute(text("RESET ROLE;"))



def test_pg_direct_insert_custody_transfers_blocked_by_privileges(seed_data):
    """
    Direct INSERT on custody_transfers table by restricted forensitrack_app role
    must be refused by PostgreSQL's privilege system (permission denied for table custody_transfers).
    Custody records may only be inserted via transfer_evidence_custody() SECURITY DEFINER.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    evidence_id = seed_data["evidence_id"]
    inv1_id = seed_data["inv1_id"]
    inv2_id = seed_data["inv2_id"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"""
                INSERT INTO {schema}.custody_transfers (
                    evidence_id, from_custodian, to_custodian, transfer_reason, transferred_by
                )
                VALUES (
                    '{evidence_id}'::uuid, '{inv1_id}'::uuid, '{inv2_id}'::uuid,
                    'Attempted forged direct transfer record', '{inv1_id}'::uuid
                );
            """))
            conn.commit()

        assert "permission denied for table custody_transfers" in str(exc_info.value).lower()
        conn.rollback()
        conn.execute(text("RESET ROLE;"))



def test_pg_forged_custody_transfer_audit_blocked_by_trigger(seed_data):
    """
    Direct INSERT of action 'CUSTODY_TRANSFER' into audit_logs by restricted forensitrack_app role
    must be rejected by guard_audit_log_entry() trigger.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    evidence_id = seed_data["evidence_id"]
    inv1_id = seed_data["inv1_id"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"""
                INSERT INTO {schema}.audit_logs (
                    actor_id, action, entity_type, entity_id, details
                )
                VALUES (
                    '{inv1_id}'::uuid, 'CUSTODY_TRANSFER', 'EVIDENCE', '{evidence_id}'::uuid,
                    '{{"forged": true}}'::jsonb
                );
            """))
            conn.commit()

        assert "Direct insertion of CUSTODY_TRANSFER audit events is prohibited" in str(exc_info.value)
        conn.rollback()
        conn.execute(text("RESET ROLE;"))



def test_pg_legitimate_audit_allowed_for_restricted_role(seed_data):
    """
    Legitimate audit event insertion (e.g. CASE_CREATED, EVIDENCE_REGISTERED)
    by restricted forensitrack_app role succeeds cleanly.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    case_id = seed_data["case_id"]
    admin_id = seed_data["admin_id"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        audit_id = conn.execute(text(f"""
            INSERT INTO {schema}.audit_logs (
                actor_id, action, entity_type, entity_id, details
            )
            VALUES (
                '{admin_id}'::uuid, 'CASE_CREATED', 'CASE', '{case_id}'::uuid,
                '{{"action": "legitimate_audit"}}'::jsonb
            )
            RETURNING id;
        """)).scalar()
        conn.commit()

        assert audit_id is not None
        conn.execute(text("RESET ROLE;"))



def test_pg_audit_logs_mutation_blocked(seed_data):
    """
    Audit log records cannot be updated or deleted by any role.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]

    with engine.connect() as conn:
        # First test restricted role denied UPDATE by privileges
        conn.execute(text(f"SET ROLE {app_role};"))
        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"UPDATE {schema}.audit_logs SET action = 'MODIFIED';"))
            conn.commit()
        assert "permission denied for table audit_logs" in str(exc_info.value).lower()
        conn.rollback()

        # Switch to table owner: trigger prevents UPDATE/DELETE
        conn.execute(text("RESET ROLE;"))

        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"DELETE FROM {schema}.audit_logs;"))
            conn.commit()
        assert "Audit logs are strictly append-only and cannot be updated or deleted" in str(exc_info.value)
        conn.rollback()


def test_pg_evidence_fields_strictly_immutable_by_trigger(seed_data):
    """
    Even if an UPDATE statement is executed by a privileged role (table owner),
    the defense-in-depth trigger blocks mutation of any core metadata field.
    """
    schema = seed_data["schema"]
    evidence_id = seed_data["evidence_id"]

    with engine.connect() as conn:
        conn.execute(text("RESET ROLE;"))
  # run as table owner

        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"""
                UPDATE {schema}.evidence
                SET sha256_hash = 'tampered_sha256_hash'
                WHERE id = '{evidence_id}';
            """))
            conn.commit()

        assert "Evidence metadata, original file references, and cryptographic hashes are strictly immutable" in str(exc_info.value)
        conn.rollback()


def test_pg_valid_atomic_custody_transfer_as_restricted_role(seed_data):
    """
    When the restricted forensitrack_app role executes the approved procedure
    public.transfer_evidence_custody(), the SECURITY DEFINER privilege escalation
    allows the atomic transfer to succeed cleanly.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    evidence_id = seed_data["evidence_id"]
    inv1_id = seed_data["inv1_id"]
    inv2_id = seed_data["inv2_id"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        transfer_id = conn.execute(text(f"""
            SELECT {schema}.transfer_evidence_custody(
                '{evidence_id}'::uuid,
                '{inv2_id}'::uuid,
                'Custody transferred for forensic lab analysis',
                '{inv1_id}'::uuid,
                '{inv1_id}'::uuid
            );
        """)).scalar()
        conn.commit()

        assert transfer_id is not None

        # Verify evidence custodian updated to inv2
        curr_custodian = conn.execute(text(f"""
            SELECT current_custodian FROM {schema}.evidence WHERE id = '{evidence_id}';
        """)).scalar()
        assert str(curr_custodian) == str(inv2_id)

        # Verify custody_transfers record created
        t_row = conn.execute(text(f"""
            SELECT from_custodian, to_custodian, transfer_reason
            FROM {schema}.custody_transfers WHERE id = '{transfer_id}';
        """)).mappings().one()
        assert str(t_row["from_custodian"]) == str(inv1_id)
        assert str(t_row["to_custodian"]) == str(inv2_id)

        # Verify audit log created
        audit_row = conn.execute(text(f"""
            SELECT action, entity_type, entity_id
            FROM {schema}.audit_logs
            WHERE entity_id = '{evidence_id}'
              AND action = 'CUSTODY_TRANSFER'
              AND details->>'transfer_id' = '{transfer_id}';
        """)).mappings().one()
        assert audit_row["action"] == "CUSTODY_TRANSFER"

        conn.execute(text("RESET ROLE;"))



def test_pg_unassigned_target_investigator_rejected_as_restricted_role(seed_data):
    """
    Restricted role attempting transfer to an unassigned investigator is rejected
    by the procedure with atomic rollback.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    evidence_id = seed_data["evidence_id"]
    inv2_id = seed_data["inv2_id"]  # current custodian
    inv3_unassigned = seed_data["inv3_unassigned_id"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"""
                SELECT {schema}.transfer_evidence_custody(
                    '{evidence_id}'::uuid,
                    '{inv3_unassigned}'::uuid,
                    'Attempt transfer to unassigned investigator',
                    '{inv2_id}'::uuid
                );
            """))
            conn.commit()

        assert "Target investigator is not assigned to this investigation case" in str(exc_info.value)
        conn.rollback()
        conn.execute(text("RESET ROLE;"))



def test_pg_unauthorized_actor_transfer_rejected_as_restricted_role(seed_data):
    """
    Restricted role executing transfer by an investigator who is not the current custodian is rejected.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    evidence_id = seed_data["evidence_id"]
    inv1_id = seed_data["inv1_id"]  # no longer custodian
    inv2_id = seed_data["inv2_id"]  # current custodian

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"""
                SELECT {schema}.transfer_evidence_custody(
                    '{evidence_id}'::uuid,
                    '{inv1_id}'::uuid,
                    'Unauthorized transfer attempt',
                    '{inv1_id}'::uuid
                );
            """))
            conn.commit()

        assert "Investigator actor is not the current custodian of this evidence" in str(exc_info.value)
        conn.rollback()
        conn.execute(text("RESET ROLE;"))



def test_pg_inactive_actor_rejected_as_restricted_role(seed_data):
    """
    Restricted role executing transfer by an inactive actor is rejected.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    evidence_id = seed_data["evidence_id"]
    inactive_id = seed_data["inactive_id"]
    inv1_id = seed_data["inv1_id"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        with pytest.raises(DBAPIError) as exc_info:
            conn.execute(text(f"""
                SELECT {schema}.transfer_evidence_custody(
                    '{evidence_id}'::uuid,
                    '{inv1_id}'::uuid,
                    'Transfer initiated by deactivated agent',
                    '{inactive_id}'::uuid
                );
            """))
            conn.commit()

        assert "Transferring actor account is inactive or deactivated" in str(exc_info.value)
        conn.rollback()
        conn.execute(text("RESET ROLE;"))



def test_pg_rls_effective_backend_access_for_app_role(seed_data):
    """
    Proves that the restricted application role has effective read access through
    its dedicated RLS policies on tables where RLS is actively enabled.
    """
    schema = seed_data["schema"]
    app_role = seed_data["app_role"]
    evidence_id = seed_data["evidence_id"]
    case_id = seed_data["case_id"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        ev_row = conn.execute(text(f"SELECT id, evidence_number FROM {schema}.evidence WHERE id = '{evidence_id}';")).mappings().one_or_none()
        assert ev_row is not None
        assert str(ev_row["id"]) == str(evidence_id)

        case_row = conn.execute(text(f"SELECT id, case_number FROM {schema}.cases WHERE id = '{case_id}';")).mappings().one_or_none()
        assert case_row is not None
        assert str(case_row["id"]) == str(case_id)

        conn.execute(text("RESET ROLE;"))



def test_pg_rls_blocks_role_without_policies(seed_data):
    """
    Proves that an unprivileged role with table SELECT grants but NO RLS policies
    receives 0 rows (default-deny RLS), verifying that RLS is actively enforced
    and that forensitrack_app's specific policies are what grant access.
    """
    schema = seed_data["schema"]
    evidence_id = seed_data["evidence_id"]
    unauth_role = f"unauth_{uuid.uuid4().hex[:8]}"

    with engine.connect() as conn:
        conn.execute(text("RESET ROLE;"))

        conn.execute(text(f"CREATE ROLE {unauth_role} WITH NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;"))
        conn.execute(text(f"GRANT {unauth_role} TO postgres;"))
        conn.execute(text(f"GRANT USAGE ON SCHEMA {schema} TO {unauth_role};"))
        conn.execute(text(f"GRANT SELECT ON {schema}.evidence TO {unauth_role};"))
        conn.commit()

        try:
            conn.execute(text(f"SET ROLE {unauth_role};"))
            # SELECT succeeds without DAC error, but returns 0 rows due to RLS default-deny
            rows = conn.execute(text(f"SELECT id FROM {schema}.evidence WHERE id = '{evidence_id}';")).fetchall()
            assert len(rows) == 0
        finally:
            conn.execute(text("RESET ROLE;"))

            conn.execute(text(f"REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM {unauth_role};"))
            conn.execute(text(f"REVOKE USAGE ON SCHEMA {schema} FROM {unauth_role};"))
            conn.execute(text(f"REVOKE {unauth_role} FROM postgres;"))
            conn.execute(text(f"DROP ROLE IF EXISTS {unauth_role};"))
            conn.commit()


@pytest.fixture(scope="module")
def pg_recovery_env():
    """
    Isolated PostgreSQL schema mirroring Migration 005 recovery procedures,
    evidence_recoveries append-only table, and hardened guard_audit_log_entry.
    """
    if engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL integration tests require a PostgreSQL database connection.")

    suffix = uuid.uuid4().hex[:8]
    schema = f"test_rec_{suffix}"
    app_role = f"test_rec_app_{suffix}"

    with engine.connect() as conn:
        can_create = conn.execute(
            text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user;")
        ).scalar()
        if not can_create:
            pytest.skip("PostgreSQL integration tests require CREATEROLE privilege.")

        conn.execute(text(f"CREATE ROLE {app_role} WITH NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;"))
        conn.execute(text(f"GRANT {app_role} TO postgres;"))
        conn.execute(text(f"CREATE SCHEMA {schema};"))
        conn.commit()

        conn.execute(text(f"""
            CREATE TABLE {schema}.profiles (
                id UUID PRIMARY KEY,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL,
                is_active BOOLEAN NOT NULL DEFAULT TRUE
            );
            CREATE TABLE {schema}.cases (
                id UUID PRIMARY KEY,
                case_number TEXT NOT NULL,
                title TEXT NOT NULL
            );
            CREATE TABLE {schema}.evidence (
                id UUID PRIMARY KEY,
                evidence_number TEXT NOT NULL,
                case_id UUID REFERENCES {schema}.cases(id),
                storage_path TEXT UNIQUE NOT NULL,
                archive_storage_path TEXT UNIQUE NULL,
                active_storage_path TEXT NULL,
                sha256_hash TEXT NOT NULL,
                current_custodian UUID REFERENCES {schema}.profiles(id)
            );
            CREATE TABLE {schema}.evidence_recoveries (
                id UUID PRIMARY KEY,
                evidence_id UUID REFERENCES {schema}.evidence(id),
                recovery_method TEXT NOT NULL CHECK (recovery_method IN ('protected_backup', 'local_original')),
                recovery_reason TEXT NOT NULL,
                registered_sha256 TEXT NOT NULL,
                recovered_sha256 TEXT NOT NULL,
                previous_storage_path TEXT NOT NULL,
                new_storage_path TEXT NOT NULL,
                preserved_altered_path TEXT NULL,
                altered_sha256 TEXT NULL,
                previous_object_status TEXT NOT NULL CHECK (previous_object_status IN ('mismatched_preserved', 'missing', 'matched')),
                recovered_by UUID REFERENCES {schema}.profiles(id),
                recovered_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT clock_timestamp()
            );
            CREATE TABLE {schema}.audit_logs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                actor_id UUID REFERENCES {schema}.profiles(id),
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id UUID,
                details JSONB DEFAULT '{{}}'::jsonb,
                created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT clock_timestamp()
            );
        """))
        conn.commit()

        conn.execute(text(f"""
            CREATE OR REPLACE FUNCTION {schema}.guard_audit_log_entry()
            RETURNS TRIGGER LANGUAGE plpgsql SET search_path = {schema}, public, pg_temp
            AS $trig$
            BEGIN
                IF TG_OP IN ('UPDATE', 'DELETE') THEN
                    RAISE EXCEPTION 'Audit logs are strictly append-only';
                END IF;
                IF TG_OP = 'INSERT' AND NEW.action IN ('CUSTODY_TRANSFER', 'EVIDENCE_RECOVERED', 'EVIDENCE_ARCHIVE_INITIALIZED') THEN
                    IF CURRENT_USER = '{app_role}' THEN
                        RAISE EXCEPTION 'Direct insertion of % audit events is prohibited', NEW.action;
                    END IF;
                END IF;
                RETURN NEW;
            END;
            $trig$;
            CREATE TRIGGER audit_log_guard BEFORE INSERT OR UPDATE OR DELETE ON {schema}.audit_logs
            FOR EACH ROW EXECUTE FUNCTION {schema}.guard_audit_log_entry();

            CREATE OR REPLACE FUNCTION {schema}.recover_evidence_object(
                p_recovery_id UUID, p_evidence_id UUID, p_recovery_method TEXT, p_recovery_reason TEXT,
                p_recovered_sha256 TEXT, p_previous_storage_path TEXT, p_new_storage_path TEXT,
                p_preserved_altered_path TEXT, p_altered_sha256 TEXT, p_previous_object_status TEXT,
                p_recovered_by UUID, p_new_archive_path TEXT DEFAULT NULL
            ) RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER SET search_path = {schema}, public, pg_temp
            AS $proc$
            DECLARE
                v_actor_role TEXT; v_actor_active BOOLEAN;
                v_reg_hash TEXT; v_active TEXT; v_orig TEXT; v_case_id UUID; v_curr TEXT;
                v_rec_prefix TEXT; v_alt_prefix TEXT;
            BEGIN
                SELECT role, is_active INTO v_actor_role, v_actor_active FROM {schema}.profiles WHERE id = p_recovered_by;
                IF NOT FOUND OR v_actor_active IS NOT TRUE OR v_actor_role <> 'administrator' THEN
                    RAISE EXCEPTION 'Active administrator authorization required for recovery';
                END IF;
                SELECT sha256_hash, active_storage_path, storage_path, case_id
                INTO v_reg_hash, v_active, v_orig, v_case_id
                FROM {schema}.evidence WHERE id = p_evidence_id FOR UPDATE;
                v_curr := COALESCE(v_active, v_orig);
                IF p_previous_storage_path IS DISTINCT FROM v_curr THEN
                    RAISE EXCEPTION 'Previous storage path mismatch';
                END IF;
                v_rec_prefix := 'cases/' || v_case_id::text || '/recovered/' || p_evidence_id::text || '_' || p_recovery_id::text || '_';
                IF left(p_new_storage_path, length(v_rec_prefix)) <> v_rec_prefix THEN
                    RAISE EXCEPTION 'Malformed recovered storage path';
                END IF;
                IF p_previous_object_status = 'mismatched_preserved' THEN
                    v_alt_prefix := 'cases/' || v_case_id::text || '/altered/' || p_evidence_id::text || '_' || p_recovery_id::text || '_';
                    IF p_preserved_altered_path IS NULL OR p_altered_sha256 IS NULL OR left(p_preserved_altered_path, length(v_alt_prefix)) <> v_alt_prefix THEN
                        RAISE EXCEPTION 'Malformed or missing preserved altered-copy metadata';
                    END IF;
                ELSIF p_previous_object_status IN ('missing', 'matched') THEN
                    IF p_preserved_altered_path IS NOT NULL OR p_altered_sha256 IS NOT NULL THEN
                        RAISE EXCEPTION 'missing or matched status must not include preserved altered-copy metadata';
                    END IF;
                END IF;
                IF lower(p_recovered_sha256) <> lower(v_reg_hash) THEN
                    RAISE EXCEPTION 'Recovery candidate SHA-256 mismatch';
                END IF;
                INSERT INTO {schema}.evidence_recoveries (
                    id, evidence_id, recovery_method, recovery_reason, registered_sha256, recovered_sha256,
                    previous_storage_path, new_storage_path, preserved_altered_path, altered_sha256,
                    previous_object_status, recovered_by
                ) VALUES (
                    p_recovery_id, p_evidence_id, p_recovery_method, p_recovery_reason, v_reg_hash, lower(p_recovered_sha256),
                    p_previous_storage_path, p_new_storage_path, p_preserved_altered_path, p_altered_sha256,
                    p_previous_object_status, p_recovered_by
                );
                UPDATE {schema}.evidence SET active_storage_path = p_new_storage_path WHERE id = p_evidence_id;
                INSERT INTO {schema}.audit_logs (actor_id, action, entity_type, entity_id, details)
                VALUES (p_recovered_by, 'EVIDENCE_RECOVERED', 'EVIDENCE', p_evidence_id, jsonb_build_object('recovery_id', p_recovery_id));
                RETURN p_recovery_id;
            END;
            $proc$;
        """))

        conn.execute(text(f"""
            GRANT USAGE ON SCHEMA {schema} TO {app_role};
            GRANT SELECT ON {schema}.profiles, {schema}.cases, {schema}.evidence, {schema}.evidence_recoveries TO {app_role};
            GRANT SELECT, INSERT ON {schema}.audit_logs TO {app_role};
            GRANT EXECUTE ON FUNCTION {schema}.recover_evidence_object(UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID, TEXT) TO {app_role};
        """))

        admin_id = uuid.uuid4()
        case_id = uuid.uuid4()
        ev_id = uuid.uuid4()
        orig_path = f"cases/{case_id}/{ev_id}_file.txt"
        reg_hash = "a" * 64
        conn.execute(text(f"INSERT INTO {schema}.profiles VALUES ('{admin_id}', 'Admin', 'administrator', true);"))
        conn.execute(text(f"INSERT INTO {schema}.cases VALUES ('{case_id}', 'PG-REC-01', 'PG Recovery');"))
        conn.execute(text(f"INSERT INTO {schema}.evidence (id, evidence_number, case_id, storage_path, sha256_hash, current_custodian) VALUES ('{ev_id}', 'EV-PG-1', '{case_id}', '{orig_path}', '{reg_hash}', '{admin_id}');"))
        conn.commit()

        yield {
            "schema": schema,
            "app_role": app_role,
            "admin_id": admin_id,
            "case_id": case_id,
            "ev_id": ev_id,
            "orig_path": orig_path,
            "reg_hash": reg_hash,
        }

        conn.execute(text("RESET ROLE;"))

        conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE;"))
        conn.execute(text(f"REVOKE {app_role} FROM postgres;"))
        conn.execute(text(f"DROP ROLE IF EXISTS {app_role};"))
        conn.commit()


def test_pg_recovery_hardening_and_audit_guard(pg_recovery_env):
    s = pg_recovery_env["schema"]
    app_role = pg_recovery_env["app_role"]
    admin_id = pg_recovery_env["admin_id"]
    case_id = pg_recovery_env["case_id"]
    ev_id = pg_recovery_env["ev_id"]
    orig_path = pg_recovery_env["orig_path"]
    reg_hash = pg_recovery_env["reg_hash"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        # 1. Direct forged EVIDENCE_RECOVERED audit insert blocked
        with pytest.raises(DBAPIError) as exc1:
            with conn.begin_nested():
                conn.execute(text(f"INSERT INTO {s}.audit_logs (actor_id, action, entity_type, entity_id) VALUES ('{admin_id}', 'EVIDENCE_RECOVERED', 'EVIDENCE', '{ev_id}');"))
        assert "prohibited" in str(exc1.value).lower()

        # 2. Previous storage path mismatch rejected
        rec_id = uuid.uuid4()
        with pytest.raises(DBAPIError) as exc2:
            with conn.begin_nested():
                conn.execute(text(f"SELECT {s}.recover_evidence_object('{rec_id}', '{ev_id}', 'protected_backup', 'Reason', '{reg_hash}', 'cases/wrong/path.txt', 'cases/{case_id}/recovered/{ev_id}_{rec_id}_file.txt', NULL, NULL, 'missing', '{admin_id}', NULL);"))
        assert "Previous storage path mismatch" in str(exc2.value)

        # 3. Malformed recovered path rejected
        with pytest.raises(DBAPIError) as exc3:
            with conn.begin_nested():
                conn.execute(text(f"SELECT {s}.recover_evidence_object('{rec_id}', '{ev_id}', 'protected_backup', 'Reason', '{reg_hash}', '{orig_path}', 'cases/other/bad.txt', NULL, NULL, 'missing', '{admin_id}', NULL);"))
        assert "Malformed recovered storage path" in str(exc3.value)

        # 4. Inconsistent preserved-copy metadata rejected
        with pytest.raises(DBAPIError) as exc4:
            with conn.begin_nested():
                conn.execute(text(f"SELECT {s}.recover_evidence_object('{rec_id}', '{ev_id}', 'protected_backup', 'Reason', '{reg_hash}', '{orig_path}', 'cases/{case_id}/recovered/{ev_id}_{rec_id}_file.txt', NULL, NULL, 'mismatched_preserved', '{admin_id}', NULL);"))
        assert "preserved altered-copy metadata" in str(exc4.value)

        # 5. Legitimate recovery succeeds and writes audit + recovery history
        new_path = f"cases/{case_id}/recovered/{ev_id}_{rec_id}_file.txt"
        alt_path = f"cases/{case_id}/altered/{ev_id}_{rec_id}_file.txt"
        conn.execute(text(f"SELECT {s}.recover_evidence_object('{rec_id}', '{ev_id}', 'protected_backup', 'Valid recovery', '{reg_hash}', '{orig_path}', '{new_path}', '{alt_path}', '{'b'*64}', 'mismatched_preserved', '{admin_id}', NULL);"))
        ev_row = conn.execute(text(f"SELECT storage_path, active_storage_path, sha256_hash FROM {s}.evidence WHERE id = '{ev_id}';")).mappings().one()
        assert ev_row["storage_path"] == orig_path
        assert ev_row["active_storage_path"] == new_path
        assert ev_row["sha256_hash"] == reg_hash

        conn.execute(text("RESET ROLE;"))




@pytest.fixture(scope="module")
def pg_custody_007_env():
    """
    Isolated PostgreSQL schema mirroring Migration 007 initial custody recording,
    guard_custody_transfer_mutation, and INITIAL_CUSTODY_RECORDED audit protection.
    """
    if engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL integration tests require a PostgreSQL database connection.")

    suffix = uuid.uuid4().hex[:8]
    schema = f"test_cust007_{suffix}"
    app_role = f"test_cust007_app_{suffix}"

    with engine.connect() as conn:
        can_create = conn.execute(
            text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user;")
        ).scalar()
        if not can_create:
            pytest.skip("PostgreSQL integration tests require CREATEROLE privilege.")

        conn.execute(text(f"CREATE ROLE {app_role} WITH NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;"))
        conn.execute(text(f"GRANT {app_role} TO postgres;"))
        conn.execute(text(f"CREATE SCHEMA {schema};"))
        conn.commit()

        conn.execute(text(f"""
            CREATE TABLE {schema}.profiles (
                id UUID PRIMARY KEY, full_name TEXT NOT NULL, role TEXT NOT NULL, is_active BOOLEAN NOT NULL DEFAULT TRUE
            );
            CREATE TABLE {schema}.cases (
                id UUID PRIMARY KEY, case_number TEXT NOT NULL, title TEXT NOT NULL
            );
            CREATE TABLE {schema}.case_assignments (
                case_id UUID REFERENCES {schema}.cases(id),
                investigator_id UUID REFERENCES {schema}.profiles(id),
                PRIMARY KEY (case_id, investigator_id)
            );
            CREATE TABLE {schema}.evidence (
                id UUID PRIMARY KEY, evidence_number TEXT NOT NULL,
                case_id UUID REFERENCES {schema}.cases(id),
                collected_by UUID REFERENCES {schema}.profiles(id),
                registered_by UUID REFERENCES {schema}.profiles(id),
                current_custodian UUID REFERENCES {schema}.profiles(id),
                collected_at TIMESTAMP WITHOUT TIME ZONE NOT NULL
            );
            CREATE TABLE {schema}.custody_transfers (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                evidence_id UUID REFERENCES {schema}.evidence(id),
                event_type TEXT NOT NULL DEFAULT 'TRANSFER' CHECK (event_type IN ('INITIAL_CUSTODY', 'TRANSFER')),
                from_custodian UUID REFERENCES {schema}.profiles(id) NULL,
                to_custodian UUID REFERENCES {schema}.profiles(id) NOT NULL,
                transfer_reason TEXT NOT NULL,
                transferred_by UUID REFERENCES {schema}.profiles(id) NOT NULL,
                transferred_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT clock_timestamp(),
                CHECK ((event_type = 'INITIAL_CUSTODY' AND from_custodian IS NULL) OR (event_type = 'TRANSFER' AND from_custodian IS NOT NULL AND from_custodian <> to_custodian))
            );
            CREATE UNIQUE INDEX idx_one_initial ON {schema}.custody_transfers (evidence_id) WHERE event_type = 'INITIAL_CUSTODY';
            CREATE TABLE {schema}.audit_logs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                actor_id UUID REFERENCES {schema}.profiles(id),
                action TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id UUID,
                details JSONB DEFAULT '{{}}'::jsonb,
                created_at TIMESTAMP WITHOUT TIME ZONE DEFAULT clock_timestamp()
            );
        """))
        conn.commit()

        conn.execute(text(f"""
            CREATE OR REPLACE FUNCTION {schema}.guard_custody_transfer_mutation()
            RETURNS TRIGGER LANGUAGE plpgsql SET search_path = {schema}, public, pg_temp AS $t$
            BEGIN
                IF TG_OP IN ('UPDATE', 'DELETE') THEN
                    RAISE EXCEPTION 'Custody transfer records are strictly append-only';
                END IF;
                IF TG_OP = 'INSERT' AND CURRENT_USER = '{app_role}' THEN
                    RAISE EXCEPTION 'Direct insertion into custody_transfers is prohibited';
                END IF;
                RETURN NEW;
            END;
            $t$;
            CREATE TRIGGER custody_transfer_guard BEFORE INSERT OR UPDATE OR DELETE ON {schema}.custody_transfers
            FOR EACH ROW EXECUTE FUNCTION {schema}.guard_custody_transfer_mutation();

            CREATE OR REPLACE FUNCTION {schema}.guard_audit_log_entry()
            RETURNS TRIGGER LANGUAGE plpgsql SET search_path = {schema}, public, pg_temp AS $a$
            BEGIN
                IF TG_OP = 'INSERT' AND NEW.action IN ('CUSTODY_TRANSFER', 'INITIAL_CUSTODY_RECORDED') AND CURRENT_USER = '{app_role}' THEN
                    RAISE EXCEPTION 'Direct insertion of % audit events is prohibited', NEW.action;
                END IF;
                RETURN NEW;
            END;
            $a$;
            CREATE TRIGGER audit_log_guard BEFORE INSERT OR UPDATE OR DELETE ON {schema}.audit_logs
            FOR EACH ROW EXECUTE FUNCTION {schema}.guard_audit_log_entry();

            CREATE OR REPLACE FUNCTION {schema}.record_initial_custody_on_insert()
            RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER SET search_path = {schema}, public, pg_temp AS $p$
            DECLARE
                v_cid UUID; v_reg_role TEXT; v_reg_active BOOLEAN;
                v_coll_role TEXT; v_coll_active BOOLEAN;
            BEGIN
                SELECT role, is_active INTO v_reg_role, v_reg_active FROM {schema}.profiles WHERE id = NEW.registered_by;
                IF NOT FOUND OR v_reg_active IS NOT TRUE OR v_reg_role NOT IN ('administrator', 'investigator') THEN
                    RAISE EXCEPTION 'Registering actor profile not found, inactive, or invalid role';
                END IF;
                IF v_reg_role = 'investigator' AND NOT EXISTS (
                    SELECT 1 FROM {schema}.case_assignments WHERE case_id = NEW.case_id AND investigator_id = NEW.registered_by
                ) THEN
                    RAISE EXCEPTION 'Registering investigator is not assigned to this investigation case';
                END IF;
                IF NEW.current_custodian IS DISTINCT FROM NEW.collected_by THEN
                    RAISE EXCEPTION 'Initial custody state mismatch';
                END IF;
                SELECT role, is_active INTO v_coll_role, v_coll_active FROM {schema}.profiles WHERE id = NEW.collected_by;
                IF NOT FOUND OR v_coll_active IS NOT TRUE THEN
                    RAISE EXCEPTION 'Collector profile not found or inactive';
                END IF;
                IF v_coll_role = 'investigator' AND NOT EXISTS (
                    SELECT 1 FROM {schema}.case_assignments WHERE case_id = NEW.case_id AND investigator_id = NEW.collected_by
                ) THEN
                    RAISE EXCEPTION 'Collector investigator is not assigned to this investigation case';
                ELSIF v_coll_role NOT IN ('administrator', 'investigator') THEN
                    RAISE EXCEPTION 'Collector must have role administrator or investigator';
                END IF;
                INSERT INTO {schema}.custody_transfers (evidence_id, event_type, from_custodian, to_custodian, transfer_reason, transferred_by)
                VALUES (NEW.id, 'INITIAL_CUSTODY', NULL, NEW.collected_by, 'Initial evidence collection and registration', NEW.registered_by)
                RETURNING id INTO v_cid;
                INSERT INTO {schema}.audit_logs (actor_id, action, entity_type, entity_id, details)
                VALUES (NEW.registered_by, 'INITIAL_CUSTODY_RECORDED', 'EVIDENCE', NEW.id, jsonb_build_object('custody_record_id', v_cid));
                RETURN NEW;
            END;
            $p$;
        """))

        conn.execute(text(f"""
            GRANT USAGE ON SCHEMA {schema} TO {app_role};
            GRANT SELECT ON {schema}.profiles, {schema}.cases, {schema}.case_assignments, {schema}.custody_transfers TO {app_role};
            GRANT SELECT, INSERT ON {schema}.evidence, {schema}.audit_logs TO {app_role};
            GRANT EXECUTE ON FUNCTION {schema}.record_initial_custody_on_insert() TO {app_role};
        """))

        admin_id, inv_ok_id, inv_bad_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        case_id, legacy_ev_id = uuid.uuid4(), uuid.uuid4()
        conn.execute(text(f"INSERT INTO {schema}.profiles VALUES ('{admin_id}', 'Admin', 'administrator', true), ('{inv_ok_id}', 'Inv1', 'investigator', true), ('{inv_bad_id}', 'Inv2', 'investigator', true);"))
        conn.execute(text(f"INSERT INTO {schema}.cases VALUES ('{case_id}', 'PG-007', 'PG Custody');"))
        conn.execute(text(f"INSERT INTO {schema}.case_assignments VALUES ('{case_id}', '{inv_ok_id}');"))
        conn.execute(text(f"INSERT INTO {schema}.evidence VALUES ('{legacy_ev_id}', 'EV-PG-LEG', '{case_id}', '{admin_id}', '{admin_id}', '{admin_id}', clock_timestamp());"))
        conn.execute(text(f"""
            CREATE TRIGGER evidence_initial_custody_trigger
            AFTER INSERT ON {schema}.evidence
            FOR EACH ROW EXECUTE FUNCTION {schema}.record_initial_custody_on_insert();
        """))
        conn.commit()

        yield {
            "schema": schema, "app_role": app_role, "admin_id": admin_id,
            "inv_ok_id": inv_ok_id, "inv_bad_id": inv_bad_id,
            "case_id": case_id, "legacy_ev_id": legacy_ev_id,
        }

        conn.execute(text("RESET ROLE;"))
        conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE;"))
        conn.execute(text(f"REVOKE {app_role} FROM postgres;"))
        conn.execute(text(f"DROP ROLE IF EXISTS {app_role};"))
        conn.commit()


def test_pg_initial_custody_and_append_only_custody_guard(pg_custody_007_env):
    s = pg_custody_007_env["schema"]
    app_role = pg_custody_007_env["app_role"]
    admin_id = pg_custody_007_env["admin_id"]
    inv_ok_id = pg_custody_007_env["inv_ok_id"]
    inv_bad_id = pg_custody_007_env["inv_bad_id"]
    case_id = pg_custody_007_env["case_id"]
    legacy_ev_id = pg_custody_007_env["legacy_ev_id"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        # 1. Direct INSERT into custody_transfers blocked
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text(f"INSERT INTO {s}.custody_transfers (evidence_id, event_type, to_custodian, transfer_reason, transferred_by) VALUES ('{legacy_ev_id}', 'INITIAL_CUSTODY', '{admin_id}', 'Forge', '{admin_id}');"))

        # 2. Direct INITIAL_CUSTODY_RECORDED audit insert blocked
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text(f"INSERT INTO {s}.audit_logs (actor_id, action, entity_type, entity_id) VALUES ('{admin_id}', 'INITIAL_CUSTODY_RECORDED', 'EVIDENCE', '{legacy_ev_id}');"))

        # 3. Legacy evidence has no INITIAL_CUSTODY and updating it does NOT trigger INITIAL_CUSTODY
        conn.execute(text("RESET ROLE;"))
        conn.execute(text(f"UPDATE {s}.evidence SET current_custodian = '{inv_ok_id}' WHERE id = '{legacy_ev_id}';"))
        assert conn.execute(text(f"SELECT count(*) FROM {s}.custody_transfers WHERE evidence_id = '{legacy_ev_id}';")).scalar() == 0

        conn.execute(text(f"SET ROLE {app_role};"))
        # 4. Unassigned registering investigator is rejected and rolls back evidence INSERT
        bad_ev_id = uuid.uuid4()
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text(f"INSERT INTO {s}.evidence VALUES ('{bad_ev_id}', 'EV-PG-BAD', '{case_id}', '{inv_ok_id}', '{inv_bad_id}', '{inv_ok_id}', clock_timestamp());"))
        assert conn.execute(text(f"SELECT count(*) FROM {s}.evidence WHERE id = '{bad_ev_id}';")).scalar() == 0

        # 5. Unassigned collector is rejected and rolls back evidence INSERT
        bad_coll_ev_id = uuid.uuid4()
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text(f"INSERT INTO {s}.evidence VALUES ('{bad_coll_ev_id}', 'EV-PG-BCOLL', '{case_id}', '{inv_bad_id}', '{admin_id}', '{inv_bad_id}', clock_timestamp());"))
        assert conn.execute(text(f"SELECT count(*) FROM {s}.evidence WHERE id = '{bad_coll_ev_id}';")).scalar() == 0

        # 6. Assigned registering investigator + valid collector automatically creates INITIAL_CUSTODY + audit log
        new_ev_id = uuid.uuid4()
        conn.execute(text(f"INSERT INTO {s}.evidence VALUES ('{new_ev_id}', 'EV-PG-NEW', '{case_id}', '{inv_ok_id}', '{inv_ok_id}', '{inv_ok_id}', clock_timestamp());"))
        cid = conn.execute(text(f"SELECT id FROM {s}.custody_transfers WHERE evidence_id = '{new_ev_id}' AND event_type = 'INITIAL_CUSTODY';")).scalar()
        assert cid is not None
        audit_cnt = conn.execute(text(f"SELECT count(*) FROM {s}.audit_logs WHERE entity_id = '{new_ev_id}' AND action = 'INITIAL_CUSTODY_RECORDED';")).scalar()
        assert audit_cnt == 1

        # 7. UPDATE and DELETE on custody_transfers blocked even as postgres
        conn.execute(text("RESET ROLE;"))
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text(f"UPDATE {s}.custody_transfers SET transfer_reason = 'Tamper' WHERE id = '{cid}';"))
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text(f"DELETE FROM {s}.custody_transfers WHERE id = '{cid}';"))


@pytest.fixture(scope="module")
def pg_audit_008_env():
    """
    Isolated PostgreSQL schema mirroring Migration 008 SHA-256 audit hash chaining,
    canonical_jsonb, server-enforced timestamps, and append-only guard.
    """
    if engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL integration tests require a PostgreSQL database connection.")

    suffix = uuid.uuid4().hex[:8]
    schema = f"test_aud008_{suffix}"
    app_role = f"test_aud008_app_{suffix}"

    with engine.connect() as conn:
        can_create = conn.execute(
            text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user;")
        ).scalar()
        if not can_create:
            pytest.skip("PostgreSQL integration tests require CREATEROLE privilege.")

        conn.execute(text("CREATE EXTENSION IF NOT EXISTS pgcrypto;"))
        conn.execute(text(f"CREATE ROLE {app_role} WITH NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;"))
        conn.execute(text(f"GRANT {app_role} TO postgres;"))
        conn.execute(text(f"CREATE SCHEMA {schema};"))
        conn.execute(text(f"""
            CREATE TABLE {schema}.audit_logs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                actor_id UUID NULL,
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id UUID NULL,
                details JSONB NOT NULL DEFAULT '{{}}'::jsonb,
                created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT (clock_timestamp() AT TIME ZONE 'UTC'),
                sequence_number BIGINT NULL,
                prev_hash TEXT NULL,
                entry_hash TEXT NULL,
                CONSTRAINT audit_logs_hash_chain_consistency_check CHECK (
                    (sequence_number IS NULL AND prev_hash IS NULL AND entry_hash IS NULL)
                    OR (sequence_number >= 1 AND prev_hash ~ '^[0-9a-f]{{64}}$' AND entry_hash ~ '^[0-9a-f]{{64}}$')
                )
            );
            CREATE UNIQUE INDEX idx_seq ON {schema}.audit_logs (sequence_number) WHERE sequence_number IS NOT NULL;
        """))
        # Insert 1 legacy row BEFORE attaching trigger
        legacy_id = uuid.uuid4()
        conn.execute(text(f"INSERT INTO {schema}.audit_logs (id, action, entity_type) VALUES ('{legacy_id}', 'LEGACY_PRE_008', 'SYSTEM');"))

        conn.execute(text(f"""
            CREATE OR REPLACE FUNCTION {schema}.canonical_jsonb(val JSONB) RETURNS TEXT LANGUAGE plpgsql IMMUTABLE AS $c$
            DECLARE v_type TEXT; v_res TEXT;
            BEGIN
                IF val IS NULL THEN RETURN 'null'; END IF;
                v_type := jsonb_typeof(val);
                IF v_type = 'object' THEN
                    SELECT '{{' || COALESCE(string_agg(to_json(k)::text || ':' || {schema}.canonical_jsonb(v), ',' ORDER BY k COLLATE "C"), '') || '}}' INTO v_res FROM jsonb_each(val) AS t(k, v);
                    RETURN v_res;
                ELSIF v_type = 'array' THEN
                    SELECT '[' || COALESCE(string_agg({schema}.canonical_jsonb(elem), ',' ORDER BY ord), '') || ']' INTO v_res FROM jsonb_array_elements(val) WITH ORDINALITY AS t(elem, ord);
                    RETURN v_res;
                ELSE
                    RETURN val::text;
                END IF;
            END;
            $c$;

            CREATE OR REPLACE FUNCTION {schema}.guard_audit_log_entry() RETURNS TRIGGER LANGUAGE plpgsql SET search_path = {schema}, public, extensions, pg_temp AS $g$
            DECLARE v_last_seq BIGINT; v_last_hash TEXT; v_next_seq BIGINT; v_prev_hash TEXT; v_payload TEXT;
            BEGIN
                IF TG_OP IN ('UPDATE', 'DELETE') THEN
                    RAISE EXCEPTION 'Audit logs are strictly append-only';
                END IF;
                IF CURRENT_USER = '{app_role}' AND (NEW.sequence_number IS NOT NULL OR NEW.prev_hash IS NOT NULL OR NEW.entry_hash IS NOT NULL) THEN
                    RAISE EXCEPTION 'Direct specification of audit hash-chain fields is prohibited';
                END IF;
                PERFORM pg_advisory_xact_lock(hashtext('{schema}.audit_logs.hash_chain'));
                NEW.id := COALESCE(NEW.id, gen_random_uuid());
                NEW.details := COALESCE(NEW.details, '{{}}'::jsonb);
                NEW.created_at := (clock_timestamp() AT TIME ZONE 'UTC');
                SELECT sequence_number, entry_hash INTO v_last_seq, v_last_hash FROM {schema}.audit_logs WHERE sequence_number IS NOT NULL ORDER BY sequence_number DESC LIMIT 1;
                IF NOT FOUND THEN v_next_seq := 1; v_prev_hash := repeat('0', 64);
                ELSE v_next_seq := v_last_seq + 1; v_prev_hash := v_last_hash; END IF;
                v_payload := 'v1|' || v_next_seq::text || '|' || v_prev_hash || '|' || lower(NEW.id::text) || '|' || COALESCE(lower(NEW.actor_id::text), '') || '|' || NEW.action || '|' || NEW.entity_type || '|' || COALESCE(lower(NEW.entity_id::text), '') || '|' || to_char(NEW.created_at, 'YYYY-MM-DD"T"HH24:MI:SS.US') || '|' || {schema}.canonical_jsonb(NEW.details);
                NEW.sequence_number := v_next_seq;
                NEW.prev_hash := v_prev_hash;
                NEW.entry_hash := encode(digest(convert_to(v_payload, 'UTF8'), 'sha256'), 'hex');
                RETURN NEW;
            END;
            $g$;

            CREATE TRIGGER audit_log_guard BEFORE INSERT OR UPDATE OR DELETE ON {schema}.audit_logs
            FOR EACH ROW EXECUTE FUNCTION {schema}.guard_audit_log_entry();

            GRANT USAGE ON SCHEMA {schema} TO {app_role};
            GRANT SELECT, INSERT ON {schema}.audit_logs TO {app_role};
            GRANT EXECUTE ON FUNCTION {schema}.canonical_jsonb(JSONB) TO {app_role};
            GRANT EXECUTE ON FUNCTION {schema}.guard_audit_log_entry() TO {app_role};
        """))
        conn.commit()

        yield {"schema": schema, "app_role": app_role, "legacy_id": legacy_id}

        conn.execute(text("RESET ROLE;"))
        conn.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE;"))
        conn.execute(text(f"REVOKE {app_role} FROM postgres;"))
        conn.execute(text(f"DROP ROLE IF EXISTS {app_role};"))
        conn.commit()


def test_pg_audit_hash_chain_and_concurrency_guard(pg_audit_008_env):
    from concurrent.futures import ThreadPoolExecutor
    from src.audit.service import compute_audit_entry_hash

    s = pg_audit_008_env["schema"]
    app_role = pg_audit_008_env["app_role"]

    with engine.connect() as conn:
        conn.execute(text(f"SET ROLE {app_role};"))

        # 1. Restricted role cannot inject sequence_number or entry_hash
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text(f"INSERT INTO {s}.audit_logs (action, entity_type, sequence_number, prev_hash, entry_hash) VALUES ('FORGE', 'SYSTEM', 99, '{'0'*64}', '{'a'*64}');"))

        # 2. Normal insert computes hash matching Python compute_audit_entry_hash byte-for-byte
        conn.execute(text(f"""
            INSERT INTO {s}.audit_logs (action, entity_type, details)
            VALUES ('CASE_CREATED', 'CASE', '{{"z": 1, "a": {{"nested": [true, "ok"]}}}}'::jsonb);
        """))
        conn.commit()

        # 2b. Restricted role UPDATE and DELETE on audit_logs are rejected by PostgreSQL
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text(f"UPDATE {s}.audit_logs SET action = 'TAMPERED' WHERE sequence_number = 1;"))
        with pytest.raises(DBAPIError):
            with conn.begin_nested():
                conn.execute(text(f"DELETE FROM {s}.audit_logs WHERE sequence_number = 1;"))

    # 3. Concurrent inserts serialize via advisory lock and form contiguous chain
    def _insert_worker(idx: int):
        with engine.connect() as c:
            c.execute(text(f"SET ROLE {app_role};"))
            c.execute(text(f"INSERT INTO {s}.audit_logs (action, entity_type, details) VALUES ('CONCURRENT_{idx}', 'SYSTEM', '{{\"idx\": {idx}}}'::jsonb);"))
            c.commit()

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_insert_worker, range(4)))

    with engine.connect() as conn:
        rows = conn.execute(text(f"SELECT * FROM {s}.audit_logs WHERE sequence_number IS NOT NULL ORDER BY sequence_number ASC;")).mappings().all()
        assert [r["sequence_number"] for r in rows] == [1, 2, 3, 4, 5]
        prev = "0" * 64
        for r in rows:
            assert r["prev_hash"] == prev
            expected = compute_audit_entry_hash(
                sequence_number=r["sequence_number"],
                prev_hash=r["prev_hash"],
                log_id=r["id"],
                actor_id=r["actor_id"],
                action=r["action"],
                entity_type=r["entity_type"],
                entity_id=r["entity_id"],
                created_at=r["created_at"],
                details=r["details"],
            )
            assert r["entry_hash"] == expected
            prev = r["entry_hash"]
