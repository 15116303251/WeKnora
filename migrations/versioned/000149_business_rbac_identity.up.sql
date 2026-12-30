-- Migration 000149: business RBAC identity mapping (v1.1 通用 RBAC 嵌入方案)
--
-- WeKnora keeps its internal UUID user rows and integer workspace IDs because
-- memberships / sessions / memory_items.subject_id reference them. The
-- business system's sys_user.id and tenant_id are bound via technical mapping
-- columns; they are NOT a second identity trust root.
--
-- - users.external_user_id    <- sys_user.id (VARCHAR(32), unique while not deleted)
-- - tenants.external_tenant_id <- sys_tenant.id (BIGINT, unique while not deleted)
--
-- Partial unique indexes avoid conflicts with historical soft-deleted rows:
-- a disabled user keeps its mapping and UUID (is_active=false, deleted_at NULL);
-- an unbound workspace is soft-deleted and its UUID is never reused.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'users') THEN
        RAISE NOTICE '[Migration 000149] users absent · skipping';
        RETURN;
    END IF;

    ALTER TABLE users ADD COLUMN IF NOT EXISTS external_user_id VARCHAR(32);
    CREATE UNIQUE INDEX IF NOT EXISTS uq_users_external_user_id
        ON users (external_user_id)
        WHERE external_user_id IS NOT NULL AND deleted_at IS NULL;
    CREATE INDEX IF NOT EXISTS idx_users_external_user_id
        ON users (external_user_id)
        WHERE external_user_id IS NOT NULL;

    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'tenants') THEN
        ALTER TABLE tenants ADD COLUMN IF NOT EXISTS external_tenant_id BIGINT;
        CREATE UNIQUE INDEX IF NOT EXISTS uq_tenants_external_tenant_id
            ON tenants (external_tenant_id)
            WHERE external_tenant_id IS NOT NULL AND deleted_at IS NULL;
        CREATE INDEX IF NOT EXISTS idx_tenants_external_tenant_id
            ON tenants (external_tenant_id)
            WHERE external_tenant_id IS NOT NULL;
    END IF;

    RAISE NOTICE '[Migration 000149] business RBAC technical mapping columns ready';
END $$;
