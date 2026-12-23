-- P2-F. One sealed escrow catalog per book. Orders are ordinal positions
-- under COLLATE "C". A set bit permanently consumes that business key,
-- including after a signed refusal. Capacity and identity are independent.
CREATE TABLE IF NOT EXISTS nomos_pg.frame_books (
    ledger_id text PRIMARY KEY REFERENCES nomos_pg.escrow_slots,
    scope text NOT NULL CHECK (length(scope)=64)
);
CREATE TABLE IF NOT EXISTS nomos_pg.frame_pages (
    ledger_id text NOT NULL REFERENCES nomos_pg.frame_books,
    page integer NOT NULL CHECK (page>=0),
    prices bigint[] NOT NULL CHECK (cardinality(prices) BETWEEN 1 AND 128),
    used bit(128) NOT NULL DEFAULT B'0'::bit(128),
    PRIMARY KEY(ledger_id,page)
);
-- A page with a single tariff stores the amount once and its exact length.
-- Older pages and mixed-price pages keep their entire ordered vector.
ALTER TABLE nomos_pg.frame_pages ADD COLUMN IF NOT EXISTS repetitions smallint
    CHECK (repetitions IS NULL OR (repetitions BETWEEN 2 AND 128 AND cardinality(prices)=1));
CREATE TABLE IF NOT EXISTS nomos_pg.frame_claims (
    fid text PRIMARY KEY CHECK (fid ~ '^[0-9a-f]{30}$'),
    scope text NOT NULL, issued bigint NOT NULL, plan text NOT NULL, sig text NOT NULL,
    inline boolean NOT NULL, claimed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS frame_scope ON nomos_pg.frame_claims(scope);
CREATE TABLE IF NOT EXISTS nomos_pg.frame_tickets (
    fid text PRIMARY KEY REFERENCES nomos_pg.frame_claims,
    outcome text NOT NULL CHECK (outcome IN ('COMMITTED','REJECTED')),
    proof text NOT NULL, recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS nomos_pg.frame_settled (
    fid text PRIMARY KEY REFERENCES nomos_pg.frame_tickets,
    settled_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- A legacy client may still have an old policy snapshot. Enforce exclusivity
-- at the common insertion point, including old binaries and direct SQL.
CREATE OR REPLACE FUNCTION nomos_pg.fence_legacy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT FROM proposed JOIN nomos_pg.frame_books USING(ledger_id)) THEN
        RAISE EXCEPTION 'native book, legacy writes prohibited' USING ERRCODE='55000';
    END IF;
    RETURN NULL;
END $$;
CREATE OR REPLACE TRIGGER frame_fence AFTER INSERT ON nomos_pg.operations
REFERENCING NEW TABLE AS proposed FOR EACH STATEMENT EXECUTE FUNCTION nomos_pg.fence_legacy();

CREATE OR REPLACE FUNCTION nomos_pg.frame_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'immutable frame history' USING ERRCODE='55000';
END $$;
DO $$
DECLARE rel text;
BEGIN
    FOREACH rel IN ARRAY ARRAY['frame_books','frame_claims','frame_tickets','frame_settled']
    LOOP
        EXECUTE format('CREATE OR REPLACE TRIGGER immutable BEFORE UPDATE OR DELETE
            ON nomos_pg.%I FOR EACH STATEMENT EXECUTE FUNCTION nomos_pg.frame_immutable()',rel);
    END LOOP;
END $$;
CREATE OR REPLACE FUNCTION nomos_pg.frame_page_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE' OR (OLD.ledger_id,OLD.page,OLD.prices,OLD.repetitions) IS DISTINCT FROM
            (NEW.ledger_id,NEW.page,NEW.prices,NEW.repetitions) OR (OLD.used & NEW.used)<>OLD.used THEN
        RAISE EXCEPTION 'cannot rewrite consumed keys or prices' USING ERRCODE='55000';
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER guard_page BEFORE UPDATE OR DELETE ON nomos_pg.frame_pages
FOR EACH ROW EXECUTE FUNCTION nomos_pg.frame_page_guard();

-- The native worker validates both signing roles. The database independently
-- arbitrates prices, freshness, scope, ownership, budget and single use.
-- Page lookups have at most 128 distinct keys, even as the catalog grows.
-- Restrict join tuning to this function and retain deterministic balance locks.
CREATE OR REPLACE FUNCTION nomos_pg.frame_claim(
    book text, id text, ts bigint, body text, issuer_sig text, payment text
) RETURNS text LANGUAGE plpgsql VOLATILE
SET enable_hashjoin = off SET enable_mergejoin = off AS $$
DECLARE
    root jsonb := body::jsonb;
    part jsonb;
    lid text;
    previous text := '';
    charge bigint;
    window_s int;
    n int := 0;
    hits int;
    stop_at bigint;
BEGIN
    IF jsonb_typeof(root) IS DISTINCT FROM 'array' OR jsonb_array_length(root) NOT BETWEEN 1 AND 64 THEN
        RAISE SQLSTATE 'N0010';
    END IF;
    FOR part IN SELECT value FROM jsonb_array_elements(root) LOOP
        lid := part->>0;
        charge := (part->>1)::bigint;
        IF lid IS NULL OR lid COLLATE "C" <= previous COLLATE "C" OR charge IS NULL OR charge<=0
            OR jsonb_array_length(part)<>3 OR jsonb_typeof(part->2) IS DISTINCT FROM 'array'
            OR jsonb_array_length(part->2) NOT BETWEEN 1 AND 128 THEN RAISE SQLSTATE 'N0010'; END IF;
        previous := lid;
        n := n + jsonb_array_length(part->2);
        IF n>128 THEN RAISE SQLSTATE 'N0010'; END IF;
        -- The conditional change takes the same balance lock as a signed top-up.
        UPDATE nomos_pg.policy p
            SET held=p.held+CASE WHEN payment IS NULL THEN charge ELSE 0 END,
                committed=p.committed+CASE WHEN payment IS NULL THEN 0 ELSE charge END
            FROM nomos_pg.frame_books b
            WHERE p.ledger_id=lid AND b.ledger_id=lid AND b.scope=book AND p.revision=1
              AND charge<=p.budget-p.held-p.committed
            RETURNING p.ttl INTO window_s;
        IF NOT FOUND THEN RAISE SQLSTATE 'N0010'; END IF;
        stop_at := least(stop_at,ts+window_s);
    END LOOP;
    -- Policy locks serialize every page mutation for each ledger. Group
    -- pages across the whole frame now, and verify the receipt count and
    -- price independently for each ledger, including short/missing pages.
    -- The prior length checks prove the bound. LIMIT exposes it to the planner.
    WITH entries AS (
        SELECT value->>0 AS key, (value->>1)::bigint AS wanted, value->2 AS slots
        FROM jsonb_array_elements(root)
    ), slots AS (
        SELECT key, v::int AS pos
        FROM entries e CROSS JOIN LATERAL jsonb_array_elements_text(e.slots) AS x(v)
        LIMIT 128
    ), masks AS (
        SELECT key, pos/128 AS page,bit_or(set_bit(B'0'::bit(128),pos%128,1)) AS mask,
               max(pos%128)+1 AS needed,array_agg(pos%128+1) AS offsets
        FROM slots WHERE pos>=0 GROUP BY key,pos/128
    ), writes AS (
        UPDATE nomos_pg.frame_pages p SET used=p.used | m.mask FROM masks m
        WHERE p.ledger_id=m.key AND p.page=m.page AND bit_count(p.used & m.mask)=0
            AND coalesce(p.repetitions,cardinality(p.prices))>=m.needed
        RETURNING p.ledger_id AS key,bit_count(m.mask) AS changed,p.prices,p.repetitions,m.offsets
    ), balances AS (
        SELECT key,sum(changed) AS delta,sum(CASE WHEN repetitions IS NOT NULL THEN prices[1]*changed
            ELSE (SELECT sum(prices[i]) FROM unnest(offsets) AS u(i)) END) AS charged
        FROM writes GROUP BY key
    )
    SELECT count(*) INTO hits FROM entries e JOIN balances b ON b.key=e.key
    WHERE b.delta=jsonb_array_length(e.slots) AND b.charged=e.wanted;
    IF hits<>jsonb_array_length(root) THEN RAISE SQLSTATE 'N0010'; END IF;
    IF ts>floor(extract(epoch FROM clock_timestamp()))+1 OR
        stop_at<=floor(extract(epoch FROM clock_timestamp())) THEN RAISE SQLSTATE 'N0010'; END IF;
    INSERT INTO nomos_pg.frame_claims(fid,scope,issued,plan,sig,inline)
        VALUES(id,book,ts,body,issuer_sig,payment IS NOT NULL);
    IF payment IS NOT NULL THEN
        -- Only the transactional simulator can commit all effects together.
        INSERT INTO nomos_pg.frame_tickets(fid,outcome,proof) VALUES(id,'COMMITTED',payment);
        INSERT INTO nomos_pg.frame_settled(fid) VALUES(id);
        RETURN 'COMMITTED';
    END IF;
    RETURN 'CLAIMED';
END $$;

CREATE OR REPLACE FUNCTION nomos_pg.frame_record(
    book text, id text, ts bigint, body text, issuer_sig text, result text, receipt text
) RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$
BEGIN
    INSERT INTO nomos_pg.frame_tickets(fid,outcome,proof)
        SELECT id,result,receipt FROM nomos_pg.frame_claims c
        WHERE c.fid=id AND c.scope=book AND c.issued=ts AND c.plan=body AND c.sig=issuer_sig
          AND NOT c.inline ON CONFLICT DO NOTHING;
    RETURN FOUND;
END $$;

CREATE OR REPLACE FUNCTION nomos_pg.frame_finish(
    book text, id text, ts bigint, body text, issuer_sig text, result text, receipt text
) RETURNS text LANGUAGE plpgsql VOLATILE AS $$
DECLARE part jsonb; charge bigint;
BEGIN
    IF NOT EXISTS (SELECT FROM nomos_pg.frame_claims c JOIN nomos_pg.frame_tickets t USING(fid)
        WHERE c.fid=id AND c.scope=book AND c.issued=ts AND c.plan=body AND c.sig=issuer_sig
            AND t.outcome=result AND t.proof=receipt) THEN RAISE SQLSTATE 'N0010'; END IF;
    INSERT INTO nomos_pg.frame_settled(fid) VALUES(id) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN
        -- A competing settler may have lost its SyncRep acknowledgement
        -- after our last read. A fresh commit covers that earlier WAL too.
        -- Lock only the first book and leave every balance unchanged.
        UPDATE nomos_pg.policy p SET held=p.held
            FROM nomos_pg.frame_books b
            WHERE p.ledger_id=(body::jsonb->0->>0)
              AND b.ledger_id=p.ledger_id AND b.scope=book;
        IF NOT FOUND THEN RAISE SQLSTATE 'N0010'; END IF;
        RETURN result;
    END IF;
    FOR part IN SELECT value FROM jsonb_array_elements(body::jsonb) LOOP
        charge := (part->>1)::bigint;
        UPDATE nomos_pg.policy p SET held=p.held-charge,
            committed=p.committed+CASE WHEN result='COMMITTED' THEN charge ELSE 0 END
            FROM nomos_pg.frame_books b WHERE p.ledger_id=part->>0 AND b.ledger_id=p.ledger_id
                AND b.scope=book AND p.held>=charge;
        IF NOT FOUND THEN RAISE SQLSTATE 'N0010'; END IF;
    END LOOP;
    RETURN result;
END $$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA nomos_pg FROM PUBLIC;
