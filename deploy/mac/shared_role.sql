-- Operator only. Apply with psql -v ON_ERROR_STOP=1 after bind on a dedicated
-- one-book PG16 spending database. Use a fresh, unprivileged cheokdo_worker
-- LOGIN and provision its credential separately. Never run as the MCP user.
-- Reapply after any schema reinstall. The worker is trusted to mutate this
-- book, and must be isolated from the clients. Never grant it to app users.
BEGIN;
DO $$
BEGIN
    IF (SELECT count(*) FROM nomos_pg.policy) <> 1 OR
       (SELECT count(*) FROM nomos_pg.shared_providers) <> 1 OR
       NOT EXISTS (SELECT FROM nomos_pg.frame_books b
                   JOIN nomos_pg.shared_providers p USING(scope)
                   JOIN nomos_pg.escrow_slots s USING(ledger_id) WHERE s.sync_required)
    THEN RAISE EXCEPTION 'a dedicated bound synchronous spending database is required';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles r
        WHERE rolname='cheokdo_worker' AND rolcanlogin AND NOT rolsuper
          AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
          AND NOT pg_catalog.pg_has_role(r.oid, 'pg_database_owner', 'MEMBER')
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member=r.oid)
    ) THEN RAISE EXCEPTION 'expected a dedicated unprivileged cheokdo_worker login';
    END IF;
END $$;

-- PG16 masks WAL sender state from ordinary logins. Only expose the existing
-- fail-closed sync check under its trusted owner's privileges. Do not give
-- the worker pg_read_all_stats or other cluster-wide monitoring rights.
REVOKE ALL ON FUNCTION nomos_pg.require_sync(text) FROM PUBLIC;
ALTER FUNCTION nomos_pg.require_sync(text) SET search_path = pg_catalog, pg_temp;
ALTER FUNCTION nomos_pg.require_sync(text) SECURITY DEFINER;

GRANT USAGE ON SCHEMA nomos_pg TO cheokdo_worker;
GRANT EXECUTE ON FUNCTION nomos_pg.require_sync(text),
    nomos_pg.frame_claim(text,text,bigint,text,text,text),
    nomos_pg.frame_record(text,text,bigint,text,text,text,text),
    nomos_pg.frame_finish(text,text,bigint,text,text,text,text)
    TO cheokdo_worker;
GRANT SELECT ON nomos_pg.shared_providers, nomos_pg.escrow_installation,
    nomos_pg.escrow_slots, nomos_pg.policy, nomos_pg.orders, nomos_pg.frame_books,
    nomos_pg.frame_pages, nomos_pg.frame_claims TO cheokdo_worker;
GRANT SELECT (fid,outcome,proof) ON nomos_pg.frame_tickets TO cheokdo_worker;
GRANT SELECT (fid) ON nomos_pg.frame_settled TO cheokdo_worker;

-- The P2-H transition functions use SECURITY INVOKER. Limit their DML to
-- balances, the append-only evidence, and the monotonic consumed-order bit.
GRANT UPDATE (held,committed) ON nomos_pg.policy TO cheokdo_worker;
GRANT UPDATE (used) ON nomos_pg.frame_pages TO cheokdo_worker;
GRANT INSERT (fid,scope,issued,plan,sig,inline) ON nomos_pg.frame_claims TO cheokdo_worker;
GRANT INSERT (fid,outcome,proof) ON nomos_pg.frame_tickets TO cheokdo_worker;
GRANT INSERT (fid) ON nomos_pg.frame_settled TO cheokdo_worker;
COMMIT;
