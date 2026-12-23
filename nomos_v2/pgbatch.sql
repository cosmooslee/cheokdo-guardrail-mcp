-- Fast path for an entirely new set of simulated provider tickets. Only
-- trusted worker roles may execute these functions. Each invocation has
-- its own transaction and uses the same policy lock as the scalar path.
CREATE OR REPLACE FUNCTION nomos_pg.record_group(
    lid text, provider_key text, body text, sig text
) RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    items jsonb := body::jsonb;
    n int := jsonb_array_length(items);
    inserted int;
BEGIN
    IF n NOT BETWEEN 1 AND 128 THEN RAISE EXCEPTION 'invalid receipt count'; END IF;
    PERFORM 1 FROM nomos_pg.policy WHERE ledger_id=lid AND provider=provider_key
        FOR NO KEY UPDATE;
    IF NOT FOUND THEN RAISE SQLSTATE 'N0003'; END IF;
    -- Plain INSERT lets unique indexes arbitrate a fresh group once.
    -- The exception block unwinds every row if even one ticket already exists.
    -- All inputs are typed in Python before signing. Compare every signed
    -- field again with durable claims inside this provider transaction.
    BEGIN
        INSERT INTO nomos_pg.tickets(ledger_id,operation_id,order_id,envelope,result,signature)
        SELECT lid,o.operation_id,o.order_id,
               to_jsonb(o)-ARRAY['manifest_id','state','receipt'],'COMMITTED',sig
        FROM jsonb_array_elements(items) AS input(v)
        JOIN nomos_pg.operations o ON o.ledger_id=lid AND o.operation_id=v->>0
        WHERE o.state IN ('CLAIMED','UNKNOWN')
          AND v=jsonb_build_array(o.operation_id,o.ledger_id,o.order_id,o.principal,
                                  o.carrier,o.amount,o.revision,o.issued_at,o.expires_at)
        ORDER BY o.operation_id;
        GET DIAGNOSTICS inserted = ROW_COUNT;
        IF inserted <> n THEN RAISE SQLSTATE 'N0002'; END IF;
        INSERT INTO nomos_pg.receipt_sets(ledger_id,signature,members) VALUES (lid,sig,body);
    EXCEPTION WHEN SQLSTATE 'N0002' OR unique_violation THEN
        -- Roll back every proposed ticket before inspecting prior outcomes.
        RETURN false;
    END;
    RETURN true;
END $$;

-- The client has verified the signature over this exact body, result and
-- ledger. Window between provider commit and settlement is recoverable.
CREATE OR REPLACE FUNCTION nomos_pg.settle_group(
    lid text, provider_key text, body text, sig text
) RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    items jsonb := body::jsonb;
    n int := jsonb_array_length(items);
    settled int;
    charge bigint;
BEGIN
    IF n NOT BETWEEN 1 AND 128 THEN RAISE EXCEPTION 'invalid settlement count'; END IF;
    PERFORM 1 FROM nomos_pg.policy WHERE ledger_id=lid AND provider=provider_key
        FOR NO KEY UPDATE;
    IF NOT FOUND THEN RAISE SQLSTATE 'N0003'; END IF;
    PERFORM 1 FROM nomos_pg.receipt_sets WHERE ledger_id=lid AND signature=sig
        AND members=body FOR SHARE;
    IF NOT FOUND THEN RAISE SQLSTATE 'N0003'; END IF;
    WITH pinned AS (
        SELECT t.operation_id,t.order_id,t.envelope,v
        FROM jsonb_array_elements(items) input(v)
        JOIN nomos_pg.tickets t ON t.ledger_id=lid AND t.operation_id=v->>0
        WHERE t.result='COMMITTED' AND t.signature=sig
        FOR SHARE OF t
    ), changes AS (
        UPDATE nomos_pg.operations AS o SET state='COMMITTED', receipt=sig
        FROM pinned t
        WHERE o.ledger_id=lid AND o.operation_id=t.operation_id AND o.order_id=t.order_id
          AND o.state IN ('CLAIMED','UNKNOWN')
          AND t.envelope::text=(to_jsonb(o)-ARRAY['manifest_id','state','receipt'])::text
          AND v=jsonb_build_array(o.operation_id,o.ledger_id,o.order_id,o.principal,
                                  o.carrier,o.amount,o.revision,o.issued_at,o.expires_at)
        RETURNING o.amount
    ) SELECT count(*),sum(amount) INTO settled,charge FROM changes;
    -- A concurrent reconciler may have settled one or more members. Abort
    -- before retrying via the full per-order verification and replay path.
    IF settled <> n THEN RAISE SQLSTATE 'N0003'; END IF;
    UPDATE nomos_pg.policy SET held=held-charge, committed=committed+charge
        WHERE ledger_id=lid;
    RETURN true;
END $$;
REVOKE EXECUTE ON FUNCTION nomos_pg.record_group(text,text,text,text),
                            nomos_pg.settle_group(text,text,text,text) FROM PUBLIC;

-- The worker already checked the signature on the exact manifest bytes.
-- Revalidate them and every current order under the balance lock. Abort
-- the entire statement on even one stale or missing reservation.
CREATE OR REPLACE FUNCTION nomos_pg.claim_manifest(
    lid text, issuer_key text, mid text, issued bigint, expiry bigint,
    rev bigint, body text, sig text
) RETURNS int LANGUAGE plpgsql VOLATILE AS $$
DECLARE
    items jsonb := body::jsonb;
    n int := jsonb_array_length(items);
    claimed int;
BEGIN
    IF n NOT BETWEEN 1 AND 128 THEN RAISE SQLSTATE 'N0004'; END IF;
    PERFORM 1 FROM nomos_pg.policy p WHERE p.ledger_id=lid AND p.issuer=issuer_key
          AND p.revision=rev AND issued+p.ttl=expiry FOR NO KEY UPDATE;
    IF NOT FOUND THEN RAISE SQLSTATE 'N0004'; END IF;
    PERFORM 1 FROM nomos_pg.manifests WHERE ledger_id=lid AND manifest_id=mid
          AND members=body AND signature=sig FOR SHARE;
    IF NOT FOUND THEN RAISE SQLSTATE 'N0004'; END IF;
    UPDATE nomos_pg.operations o SET state='CLAIMED'
    FROM jsonb_to_recordset(items) AS x(op text,job text,actor text,fleet text,cost_krw bigint)
    JOIN nomos_pg.orders c ON c.ledger_id=lid AND c.order_id=x.job AND c.principal=x.actor
                            AND c.carrier=x.fleet AND c.amount=x.cost_krw
    WHERE o.ledger_id=lid AND o.operation_id=x.op AND o.manifest_id=mid
      AND o.revision=rev AND o.issued_at=issued AND o.expires_at=expiry
      AND o.state='RESERVED' AND o.order_id=x.job AND o.principal=x.actor
      AND o.carrier=x.fleet AND o.amount=x.cost_krw;
    GET DIAGNOSTICS claimed = ROW_COUNT;
    IF claimed<>n OR issued>floor(extract(epoch FROM clock_timestamp()))+1
       OR expiry<=floor(extract(epoch FROM clock_timestamp())) THEN
        RAISE SQLSTATE 'N0004';
    END IF;
    RETURN claimed;
END $$;
REVOKE EXECUTE ON FUNCTION nomos_pg.claim_manifest(text,text,text,bigint,bigint,bigint,text,text)
FROM PUBLIC;
