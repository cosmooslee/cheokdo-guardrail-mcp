-- One allocation authority. Issued capacity includes undelivered grants.
CREATE TABLE IF NOT EXISTS nomos_pg.escrow_roots (
    root_id text PRIMARY KEY, authority text NOT NULL,
    issuer text NOT NULL, provider text NOT NULL, ttl int NOT NULL CHECK (ttl BETWEEN 1 AND 86400),
    budget bigint NOT NULL CHECK (budget BETWEEN 1 AND 1000000000000000),
    allocated bigint NOT NULL CHECK (allocated BETWEEN 0 AND budget),
    sync_required boolean NOT NULL,
    CHECK (authority<>issuer AND authority<>provider AND issuer<>provider)
);
CREATE TABLE IF NOT EXISTS nomos_pg.escrow_nodes (
    root_id text NOT NULL REFERENCES nomos_pg.escrow_roots, node text NOT NULL,
    principal text NOT NULL, catalog text NOT NULL,
    ledger_id text NOT NULL UNIQUE, site text,
    cap bigint NOT NULL CHECK (cap BETWEEN 1 AND 1000000000000000),
    sequence bigint NOT NULL DEFAULT 0 CHECK (sequence>=0),
    PRIMARY KEY (root_id,node)
);
-- A principal may use multiple shards only via an explicit order map.
ALTER TABLE nomos_pg.escrow_nodes DROP CONSTRAINT IF EXISTS escrow_nodes_root_id_principal_key;
CREATE TABLE IF NOT EXISTS nomos_pg.escrow_grants (
    root_id text NOT NULL, request_id text NOT NULL, node text NOT NULL,
    amount bigint NOT NULL CHECK (amount>0), sequence bigint NOT NULL,
    cap bigint NOT NULL CHECK (cap>=amount), signature text NOT NULL,
    PRIMARY KEY (root_id,request_id), UNIQUE (root_id,node,sequence),
    FOREIGN KEY (root_id,node) REFERENCES nomos_pg.escrow_nodes
);
-- Local tables need no connection or foreign key to the allocation authority.
CREATE TABLE IF NOT EXISTS nomos_pg.escrow_installation (
    singleton boolean PRIMARY KEY CHECK (singleton), installation_id text NOT NULL
);
CREATE TABLE IF NOT EXISTS nomos_pg.escrow_slots (
    ledger_id text PRIMARY KEY REFERENCES nomos_pg.policy,
    root_id text NOT NULL, node text NOT NULL, site text NOT NULL,
    authority text NOT NULL, principal text NOT NULL, catalog text NOT NULL,
    sync_required boolean NOT NULL,
    cap bigint NOT NULL CHECK (cap BETWEEN 1 AND 1000000000000000),
    sequence bigint NOT NULL CHECK (sequence>=0),
    signature text NOT NULL, UNIQUE (root_id,node)
);

-- The existing policy row is the local limit. Escrow never changes its
-- revision, issuer, provider, TTL or catalog. Top-ups first advance the
-- authenticated slot under the same policy lock, in the same transaction.
CREATE OR REPLACE FUNCTION nomos_pg.guard_escrow_policy() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE allowed bigint;
BEGIN
    SELECT cap INTO allowed FROM nomos_pg.escrow_slots WHERE ledger_id=OLD.ledger_id;
    IF FOUND AND (NEW.budget <> allowed OR NEW.budget < OLD.budget OR
        (NEW.ledger_id,NEW.revision,NEW.issuer,NEW.provider,NEW.ttl) IS DISTINCT FROM
        (OLD.ledger_id,OLD.revision,OLD.issuer,OLD.provider,OLD.ttl)) THEN
        RAISE EXCEPTION 'escrow policy is sealed' USING ERRCODE='55000';
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER escrow_cap BEFORE UPDATE OF ledger_id,budget,revision,issuer,provider,ttl
ON nomos_pg.policy FOR EACH ROW EXECUTE FUNCTION nomos_pg.guard_escrow_policy();

CREATE OR REPLACE FUNCTION nomos_pg.guard_escrow_orders() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        IF EXISTS (SELECT FROM old_orders JOIN nomos_pg.escrow_slots USING(ledger_id)) THEN
            RAISE EXCEPTION 'escrow catalog is sealed' USING ERRCODE='55000';
        END IF;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        IF EXISTS (SELECT FROM new_orders JOIN nomos_pg.escrow_slots USING(ledger_id)) THEN
            RAISE EXCEPTION 'escrow catalog is sealed' USING ERRCODE='55000';
        END IF;
    END IF;
    RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER escrow_new_orders AFTER INSERT ON nomos_pg.orders
REFERENCING NEW TABLE AS new_orders FOR EACH STATEMENT EXECUTE FUNCTION nomos_pg.guard_escrow_orders();
CREATE OR REPLACE TRIGGER escrow_old_orders AFTER DELETE ON nomos_pg.orders
REFERENCING OLD TABLE AS old_orders FOR EACH STATEMENT EXECUTE FUNCTION nomos_pg.guard_escrow_orders();
CREATE OR REPLACE TRIGGER escrow_changed_orders AFTER UPDATE ON nomos_pg.orders
REFERENCING NEW TABLE AS new_orders OLD TABLE AS old_orders FOR EACH STATEMENT
EXECUTE FUNCTION nomos_pg.guard_escrow_orders();
REVOKE EXECUTE ON FUNCTION nomos_pg.guard_escrow_policy(),nomos_pg.guard_escrow_orders() FROM PUBLIC;
