-- Only for the offline restore created by test_auth_operations.py.
BEGIN;
DO $$
BEGIN
    IF current_database() <> 'auth_quarantine' THEN
        RAISE EXCEPTION 'expected disposable quarantine database';
    END IF;
    IF to_regclass('public.email_changes') IS NULL THEN
        RAISE EXCEPTION 'apply migration 0021 before quarantining restored accounts';
    END IF;
    DELETE FROM email_changes;
    IF to_regclass('public.qr_sign_ins') IS NOT NULL THEN
        DELETE FROM qr_sign_ins;
    END IF;
    IF to_regclass('public.passkey_challenges') IS NOT NULL THEN
        DELETE FROM passkey_challenges;
        -- No credential, including a key removed since the dump, is trusted.
        -- The original dump stays offline for independent reconciliation.
        DELETE FROM passkeys;
    END IF;
    -- Migration 0018 ties device trust to the binding being revoked.
    IF to_regclass('public.action_proofs') IS NOT NULL THEN
        UPDATE devices SET trust_verifier = NULL, trusted_until = NULL
        WHERE trust_verifier IS NOT NULL;
        DELETE FROM action_proofs;
        DELETE FROM totp_enrollments;
        DELETE FROM recovery_codes;
    END IF;
END $$;
-- A drill-only hold excludes every restored owner from normal access AND
-- from both self-service return paths. Preserve identity reservations, the
-- original suspension ID and the original deadline. Do not mark as deleted.
ALTER TABLE users DROP CONSTRAINT account_state_valid,
    ADD CONSTRAINT account_state_valid CHECK (
        account_state = 'quarantined' OR (
            account_state IN ('active', 'deactivated', 'pending_deletion')
            AND (suspension_id IS NULL) = (account_state = 'active')
            AND (cancel_before IS NOT NULL) = (account_state = 'pending_deletion')
        )
    );
UPDATE users SET account_state = 'quarantined';
UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL;
UPDATE devices SET binding_hash = NULL WHERE binding_hash IS NOT NULL;
UPDATE email_verifications SET used_at = now() WHERE used_at IS NULL;
UPDATE password_resets SET used_at = now() WHERE used_at IS NULL;
UPDATE email_outbox
SET status = 'dead', payload = '{}'::jsonb, lease_id = NULL, locked_until = NULL,
    last_error = 'restore_quarantine', updated_at = now()
WHERE status IN ('pending', 'processing');
COMMIT;
