-- Operator only. Apply on the dedicated bound PG16 book as the trusted
-- database administrator. Provision cheokdo_reporter as a fresh LOGIN first.
-- This role has no access to the order directory or signing keys.
BEGIN;
DO $check$
BEGIN
    IF (SELECT count(*) FROM nomos_pg.policy) <> 1 OR
       (SELECT count(*) FROM nomos_pg.shared_providers) <> 1 OR
       NOT EXISTS (SELECT FROM nomos_pg.frame_books b
                   JOIN nomos_pg.shared_providers p USING(scope)
                   JOIN nomos_pg.escrow_slots s USING(ledger_id) WHERE s.sync_required)
    THEN RAISE EXCEPTION 'expected one bound synchronous spending database';
    END IF;
    IF NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles r
        WHERE rolname='cheokdo_reporter' AND rolcanlogin AND NOT rolsuper
          AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls
          AND NOT pg_catalog.pg_has_role(r.oid, 'pg_database_owner', 'MEMBER')
          AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members WHERE member=r.oid)
    ) THEN RAISE EXCEPTION 'expected an unprivileged cheokdo_reporter login';
    END IF;
END $check$;

-- require_sync() deliberately rejects read-only sessions. Give the reporter
-- one boolean sample. This is never a write fence or a durability receipt.
CREATE OR REPLACE FUNCTION nomos_pg.shared_sync_observed() RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $health$
    SELECT NOT pg_is_in_recovery()
       AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
       AND current_setting('synchronous_commit')='on'
       AND current_setting('synchronous_standby_names') <> ''
       AND EXISTS (SELECT FROM pg_catalog.pg_stat_get_wal_senders()
                   WHERE pid IS NOT NULL AND state='streaming'
                     AND sync_state='sync' AND flush_lsn IS NOT NULL)
$health$;
REVOKE ALL ON FUNCTION nomos_pg.shared_sync_observed() FROM PUBLIC;
GRANT USAGE ON SCHEMA nomos_pg TO cheokdo_reporter;
GRANT EXECUTE ON FUNCTION nomos_pg.shared_sync_observed() TO cheokdo_reporter;
GRANT SELECT (ledger_id,held,budget,issuer,provider,ttl,revision) ON nomos_pg.policy TO cheokdo_reporter;
GRANT SELECT (scope) ON nomos_pg.shared_providers TO cheokdo_reporter;
GRANT SELECT (installation_id) ON nomos_pg.escrow_installation TO cheokdo_reporter;
GRANT SELECT ON nomos_pg.escrow_slots, nomos_pg.frame_books, nomos_pg.frame_pages,
    nomos_pg.frame_claims TO cheokdo_reporter;
GRANT SELECT (fid,outcome,proof) ON nomos_pg.frame_tickets TO cheokdo_reporter;
GRANT SELECT (fid) ON nomos_pg.frame_settled TO cheokdo_reporter;
COMMIT;
