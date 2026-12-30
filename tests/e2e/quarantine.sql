-- Only for the offline restore created by test_auth_operations.py.
BEGIN;
DO $$
BEGIN
    IF current_database() <> 'auth_quarantine' THEN
        RAISE EXCEPTION 'expected disposable quarantine database';
    END IF;
END $$;
UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL;
UPDATE devices SET binding_hash = NULL WHERE binding_hash IS NOT NULL;
UPDATE email_verifications SET used_at = now() WHERE used_at IS NULL;
UPDATE password_resets SET used_at = now() WHERE used_at IS NULL;
UPDATE email_outbox
SET status = 'dead', payload = '{}'::jsonb, lease_id = NULL, locked_until = NULL,
    last_error = 'restore_quarantine', updated_at = now()
WHERE status IN ('pending', 'processing');
COMMIT;
