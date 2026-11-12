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
        conn.execute(text("RESET ROLE;"))  # run as table owner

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

