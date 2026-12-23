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
        ORDER BY o.operation_id ON CONFLICT DO NOTHING;
        GET DIAGNOSTICS inserted = ROW_COUNT;
        IF inserted <> n THEN RAISE SQLSTATE 'N0002'; END IF;
        INSERT INTO nomos_pg.receipt_sets(ledger_id,signature,members) VALUES (lid,sig,body);
    EXCEPTION WHEN SQLSTATE 'N0002' THEN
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
    WITH changes AS (
        UPDATE nomos_pg.operations AS o SET state='COMMITTED', receipt=sig
        FROM jsonb_array_elements(items) input(v)
        JOIN nomos_pg.tickets t ON t.ledger_id=lid AND t.operation_id=v->>0
        WHERE o.ledger_id=lid AND o.operation_id=t.operation_id AND o.order_id=t.order_id
          AND t.result='COMMITTED' AND t.signature=sig AND o.state IN ('CLAIMED','UNKNOWN')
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
