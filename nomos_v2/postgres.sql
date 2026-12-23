-- One authoritative PostgreSQL primary. Balance updates serialize on the policy row.
CREATE SCHEMA IF NOT EXISTS nomos_pg;
REVOKE CREATE ON SCHEMA nomos_pg FROM PUBLIC;
CREATE TABLE IF NOT EXISTS nomos_pg.policy (
    ledger_id text PRIMARY KEY,
    issuer text NOT NULL, provider text NOT NULL CHECK (provider <> issuer),
    budget bigint NOT NULL CHECK (budget BETWEEN 1 AND 1000000000000000),
    held bigint NOT NULL DEFAULT 0 CHECK (held >= 0),
    committed bigint NOT NULL DEFAULT 0 CHECK (committed >= 0),
    revision bigint NOT NULL DEFAULT 1,
    ttl int NOT NULL CHECK (ttl BETWEEN 1 AND 86400),
    CHECK (held + committed <= budget)
);
CREATE TABLE IF NOT EXISTS nomos_pg.orders (
    ledger_id text REFERENCES nomos_pg.policy NOT NULL,
    order_id text NOT NULL, principal text NOT NULL, carrier text NOT NULL,
    amount bigint NOT NULL CHECK (amount BETWEEN 1 AND 1000000000000000),
    PRIMARY KEY (ledger_id,order_id)
);
CREATE TABLE IF NOT EXISTS nomos_pg.manifests (
    ledger_id text REFERENCES nomos_pg.policy NOT NULL,
    manifest_id text NOT NULL, members text NOT NULL, signature text NOT NULL,
    PRIMARY KEY (ledger_id, manifest_id)
);
CREATE TABLE IF NOT EXISTS nomos_pg.operations (
    ledger_id text REFERENCES nomos_pg.policy NOT NULL, operation_id text NOT NULL,
    order_id text NOT NULL, principal text NOT NULL, carrier text NOT NULL,
    amount bigint NOT NULL CHECK (amount BETWEEN 1 AND 1000000000000000),
    revision bigint NOT NULL, issued_at bigint NOT NULL,
    expires_at bigint NOT NULL CHECK (expires_at > issued_at),
    manifest_id text NOT NULL,
    state text NOT NULL CHECK (state IN
        ('RESERVED','CLAIMED','UNKNOWN','COMMITTED','REJECTED','EXPIRED','REVOKED')),
    receipt text,
    PRIMARY KEY (ledger_id,operation_id), UNIQUE (ledger_id,order_id),
    CHECK ((state IN ('COMMITTED','REJECTED')) = (receipt IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS pg_expiry ON nomos_pg.operations(ledger_id,expires_at)
    WHERE state='RESERVED';
CREATE TABLE IF NOT EXISTS nomos_pg.events (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ledger_id text NOT NULL, operation_id text NOT NULL, state text NOT NULL,
    at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS pg_history ON nomos_pg.events(ledger_id,operation_id,seq);
-- Optional signed provider batches. Existing scalar receipts need no migration.
CREATE TABLE IF NOT EXISTS nomos_pg.receipt_sets (
    ledger_id text REFERENCES nomos_pg.policy NOT NULL,
    signature text NOT NULL, members text NOT NULL,
    PRIMARY KEY (ledger_id, signature)
);
CREATE TABLE IF NOT EXISTS nomos_pg.tickets (
    ledger_id text NOT NULL, operation_id text NOT NULL, order_id text NOT NULL,
    envelope jsonb NOT NULL, result text NOT NULL CHECK(result IN ('COMMITTED','REJECTED')),
    signature text NOT NULL, PRIMARY KEY(ledger_id,order_id), UNIQUE(ledger_id,operation_id),
    FOREIGN KEY (ledger_id,operation_id) REFERENCES nomos_pg.operations
);

CREATE OR REPLACE FUNCTION nomos_pg.transition() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT (
        (OLD.state='RESERVED' AND NEW.state IN ('CLAIMED','REVOKED','EXPIRED')) OR
        (OLD.state='CLAIMED' AND NEW.state='UNKNOWN') OR
        (OLD.state IN ('CLAIMED','UNKNOWN') AND NEW.state IN ('REJECTED','COMMITTED'))
    ) THEN
        RAISE EXCEPTION 'invalid transition';
    END IF;
    -- Compare every other column natively, including any future additions.
    -- OLD is local to this AFTER trigger. No row is written by these assignments.
    OLD.state := NEW.state;
    OLD.receipt := NEW.receipt;
    IF OLD IS DISTINCT FROM NEW THEN
        RAISE EXCEPTION 'invalid transition';
    END IF;
    RETURN NEW;
END $$;
-- Batch the audit writes for mass expiration and revocation too. Each row
-- still gets its own event, in the same transaction as its validated change.
CREATE OR REPLACE FUNCTION nomos_pg.reserved_events() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' AND EXISTS (SELECT FROM changed WHERE state <> 'RESERVED') THEN
        RAISE EXCEPTION 'invalid initial state';
    END IF;
    INSERT INTO nomos_pg.events(ledger_id,operation_id,state)
        SELECT ledger_id,operation_id,state FROM changed;
    RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER new_reservations AFTER INSERT ON nomos_pg.operations
REFERENCING NEW TABLE AS changed FOR EACH STATEMENT
EXECUTE FUNCTION nomos_pg.reserved_events();
CREATE OR REPLACE TRIGGER validate_transition AFTER UPDATE ON nomos_pg.operations
FOR EACH ROW EXECUTE FUNCTION nomos_pg.transition();
CREATE OR REPLACE TRIGGER changed_events AFTER UPDATE ON nomos_pg.operations
REFERENCING NEW TABLE AS changed FOR EACH STATEMENT
EXECUTE FUNCTION nomos_pg.reserved_events();

-- Caller already holds the policy lock. A claimed operation never expires.
CREATE OR REPLACE FUNCTION nomos_pg.expire_locked(lid text, ts bigint)
RETURNS bigint LANGUAGE sql VOLATILE AS $$
    WITH released AS (
        UPDATE nomos_pg.operations SET state='EXPIRED'
        WHERE ledger_id=lid AND state='RESERVED' AND expires_at<=ts RETURNING amount
    ) SELECT coalesce(sum(amount),0)::bigint FROM released;
$$;

-- One synchronous commit per group. All order costs and actors are rechecked
-- against the locked version. Responses are positional, including duplicates.
CREATE OR REPLACE FUNCTION nomos_pg.reserve(
    lid text, expected bigint, signer text, issued bigint,
    batch_id text, signed_members text, sig text
) RETURNS TABLE (idx int, operation_id text, order_id text, amount bigint,
                 expires_at bigint, state text)
LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    p nomos_pg.policy%ROWTYPE;
    ts bigint;
    delta bigint;
    request record;
    accepted int[] := '{}';
    requests jsonb := signed_members::jsonb;
BEGIN
    IF jsonb_array_length(requests) NOT BETWEEN 1 AND 128 THEN
        RAISE EXCEPTION 'invalid group size';
    END IF;
    SELECT * INTO STRICT p FROM nomos_pg.policy WHERE ledger_id=lid FOR UPDATE;
    IF p.issuer <> signer THEN RAISE EXCEPTION 'issuer mismatch'; END IF;
    IF p.revision <> expected THEN
        idx := -1; RETURN NEXT; RETURN;
    END IF;
    ts := floor(extract(epoch FROM clock_timestamp()))::bigint;
    IF issued > ts + 1 OR issued + p.ttl <= ts THEN
        RAISE EXCEPTION 'grant outside time window';
    END IF;
    delta := -nomos_pg.expire_locked(lid, ts);
    -- Parameterized index lookups avoid table scans as the catalog grows.
    FOR request IN
        SELECT x.*, o.operation_id AS old_id, o.state AS old_state,
               o.expires_at AS old_expiry, o.principal AS old_actor,
               o.carrier AS old_fleet, o.amount AS old_cost
        FROM jsonb_to_recordset(requests)
            AS x(i int, op text, job text, actor text, fleet text, cost_krw bigint)
        JOIN LATERAL (SELECT 1 FROM nomos_pg.orders c
           WHERE c.ledger_id=lid AND c.order_id=x.job AND c.principal=x.actor
             AND c.carrier=x.fleet AND c.amount=x.cost_krw OFFSET 0) valid ON true
        LEFT JOIN LATERAL (SELECT prior.* FROM nomos_pg.operations prior
           WHERE prior.ledger_id=lid AND prior.order_id=x.job OFFSET 0) o ON true
        ORDER BY x.i
    LOOP
        idx := request.i; order_id := request.job; amount := request.cost_krw;
        IF request.old_id IS NOT NULL THEN
            IF (request.old_actor,request.old_fleet,request.old_cost) <>
               (request.actor,request.fleet,request.cost_krw) THEN CONTINUE; END IF;
            operation_id := request.old_id; expires_at := request.old_expiry;
            state := request.old_state;
        ELSE
            IF p.committed+p.held+delta+request.cost_krw > p.budget THEN CONTINUE; END IF;
            operation_id := request.op; expires_at := issued+p.ttl; state := 'RESERVED';
            accepted := array_append(accepted,idx);
            delta := delta + request.cost_krw;
        END IF;
        RETURN NEXT;
    END LOOP;
    IF cardinality(accepted) > 0 THEN
        INSERT INTO nomos_pg.manifests VALUES (lid,batch_id,signed_members,sig);
        INSERT INTO nomos_pg.operations
            (ledger_id,operation_id,order_id,principal,carrier,amount,revision,
             issued_at,expires_at,manifest_id,state)
        SELECT lid,x.op,x.job,x.actor,x.fleet,x.cost_krw,expected,issued,issued+p.ttl,
               batch_id,'RESERVED'
        FROM jsonb_to_recordset(requests)
            AS x(i int, op text, job text, actor text, fleet text, cost_krw bigint)
        WHERE x.i=ANY(accepted);
    END IF;
    IF delta <> 0 THEN
        UPDATE nomos_pg.policy SET held=held+delta WHERE ledger_id=lid;
    END IF;
END $$;
-- A group of new, fully funded orders can do its expensive work in parallel.
-- The conditional budget update is the serialization point. A failed attempt
-- leaves no hold, proposal, event or operation. Mixed groups use reserve().
CREATE OR REPLACE FUNCTION nomos_pg.admit(
    lid text, expected bigint, signer text, issued bigint,
    batch_id text, signed_members text, sig text, compact boolean
) RETURNS TABLE (idx int, operation_id text, order_id text, amount bigint,
                 expires_at bigint, state text)
LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    p nomos_pg.policy%ROWTYPE;
    requests jsonb := signed_members::jsonb;
    n int := jsonb_array_length(requests);
    total_cost bigint;
    accepted int;
    conflict_name text;
    guard bigint := hashtextextended(lid, 77422);
BEGIN
    IF n NOT BETWEEN 1 AND 128 THEN RAISE EXCEPTION 'invalid group size'; END IF;
    IF n > 1 THEN
        BEGIN
            -- Do not mix optimistic insert-first and fallback lock-first writers.
            -- PostgreSQL releases this shared lock on subtransaction rollback.
            PERFORM pg_advisory_xact_lock_shared(guard);
            SELECT * INTO STRICT p FROM nomos_pg.policy WHERE ledger_id=lid;
            -- Each order costs at least one. Skip speculative inserts even
            -- before parsing the amounts when the full group cannot fit.
            IF p.revision <> expected OR p.issuer <> signer OR
               p.budget-p.held-p.committed < n OR EXISTS (
                SELECT FROM nomos_pg.operations o WHERE o.ledger_id=lid AND o.state='RESERVED'
                AND o.expires_at <= floor(extract(epoch FROM statement_timestamp()))::bigint
            ) THEN RAISE SQLSTATE 'N0001'; END IF;

            INSERT INTO nomos_pg.manifests VALUES (lid,batch_id,signed_members,sig);
            WITH pending AS (
                INSERT INTO nomos_pg.operations
                    (ledger_id, operation_id, order_id, principal, carrier, amount, revision,
                     issued_at, expires_at, manifest_id, state)
                SELECT lid,x.op,x.job,x.actor,x.fleet,x.cost_krw,expected,issued,
                       issued+p.ttl,batch_id,'RESERVED'
                FROM jsonb_to_recordset(requests)
                    AS x(i int, op text, job text, actor text, fleet text, cost_krw bigint)
                JOIN LATERAL (SELECT 1 FROM nomos_pg.orders c
                    WHERE c.ledger_id=lid AND c.order_id=x.job AND c.principal=x.actor
                      AND c.carrier=x.fleet AND c.amount=x.cost_krw OFFSET 0) valid ON true
                ORDER BY x.job
                RETURNING nomos_pg.operations.amount AS cost
            )
            SELECT count(*),sum(cost) INTO accepted,total_cost FROM pending;
            IF accepted <> n THEN RAISE SQLSTATE 'N0001'; END IF;

            -- READ COMMITTED rechecks the predicate on the current locked row.
            UPDATE nomos_pg.policy SET held=held+total_cost
            WHERE ledger_id=lid AND revision=expected AND issuer=signer
              AND held+committed+total_cost<=budget;
            IF NOT FOUND THEN RAISE SQLSTATE 'N0001'; END IF;
            IF issued>floor(extract(epoch FROM clock_timestamp()))+1 OR
               issued+p.ttl<=floor(extract(epoch FROM clock_timestamp())) THEN
                RAISE EXCEPTION 'grant outside time window';
            END IF;
            -- The caller already signed every field. For a completely new
            -- group a single bound acknowledgement avoids re-parsing JSON
            -- and returning every proposal while the policy lock is held.
            IF compact THEN
                RETURN QUERY SELECT -2,batch_id,NULL::text,accepted::bigint,
                                    issued+p.ttl,'RESERVED'::text;
                RETURN;
            END IF;
            RETURN QUERY SELECT x.i,x.op,x.job,x.cost_krw,issued+p.ttl,'RESERVED'::text
               FROM jsonb_to_recordset(requests)
                    AS x(i int, op text, job text, cost_krw bigint);
            RETURN;
        EXCEPTION
            WHEN SQLSTATE 'N0001' THEN NULL;
            WHEN unique_violation THEN
                -- Let the unique indexes arbitrate without probing both
                -- twice for every fresh order. Discard the entire group on
                -- conflict, then recheck existing orders under the lock.
                -- Propagate unrelated collisions (manifest, audit sequence).
                GET STACKED DIAGNOSTICS conflict_name = CONSTRAINT_NAME;
                IF conflict_name NOT IN ('operations_ledger_id_order_id_key',
                                         'operations_pkey') THEN RAISE; END IF;
        END;
    END IF;
    PERFORM pg_advisory_xact_lock(guard);
    RETURN QUERY SELECT * FROM nomos_pg.reserve(
        lid,expected,signer,issued,batch_id,signed_members,sig);
END $$;
-- Retain the original per-row SQL interface for existing clients.
CREATE OR REPLACE FUNCTION nomos_pg.admit(
    lid text, expected bigint, signer text, issued bigint,
    batch_id text, signed_members text, sig text
) RETURNS TABLE (idx int, operation_id text, order_id text, amount bigint,
                 expires_at bigint, state text)
LANGUAGE sql VOLATILE AS $$
    SELECT * FROM nomos_pg.admit($1,$2,$3,$4,$5,$6,$7,false);
$$;

-- Optional HA profile. A lost receiver must not silently relax durability.
-- The preflight is an availability check. PostgreSQL's synchronous commit
-- (not this snapshot) waits for the WAL flush if the peer goes away mid-call.
CREATE OR REPLACE FUNCTION nomos_pg.require_sync(lid text) RETURNS text
LANGUAGE plpgsql VOLATILE AS $$
BEGIN
    IF pg_is_in_recovery() OR current_setting('transaction_read_only') <> 'off'
       OR current_setting('synchronous_commit') <> 'on'
       OR current_setting('fsync') <> 'on' OR current_setting('full_page_writes') <> 'on'
       OR current_setting('synchronous_standby_names') = ''
       -- These three fields in the PG16 replication view all come from
       -- the WAL sender. Avoid scanning every unrelated backend per commit.
       OR NOT EXISTS (SELECT FROM pg_catalog.pg_stat_get_wal_senders()
              WHERE pid IS NOT NULL AND state='streaming' AND sync_state='sync'
                AND flush_lsn IS NOT NULL) THEN
        RAISE EXCEPTION 'synchronous writer unavailable' USING ERRCODE = '55000';
    END IF;
    RETURN lid;
END $$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA nomos_pg FROM PUBLIC;
