-- Reverse 000096: drop the technical mapping columns and indexes.
DO $$
BEGIN
    DROP INDEX IF EXISTS idx_users_external_user_id;
    DROP INDEX IF EXISTS uq_users_external_user_id;
    ALTER TABLE users DROP COLUMN IF EXISTS external_user_id;

    DROP INDEX IF EXISTS idx_tenants_external_tenant_id;
    DROP INDEX IF EXISTS uq_tenants_external_tenant_id;
    ALTER TABLE tenants DROP COLUMN IF EXISTS external_tenant_id;
END $$;
