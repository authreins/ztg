-- What else a provider needs to find a secret, by name. Before, only AWS had anything.
ALTER TABLE connectors ADD COLUMN secret_settings jsonb NOT NULL DEFAULT '{}';
-- Not an UPDATE, which row-level security would let miss every row without an error.
ALTER TABLE connectors ALTER COLUMN secret_settings TYPE jsonb
    USING CASE WHEN aws_role_arn IS NULL THEN '{}' ELSE jsonb_build_object('role_arn', aws_role_arn) END;
ALTER TABLE connectors DROP CONSTRAINT secret_ref_is_a_pointer;
ALTER TABLE connectors DROP COLUMN aws_role_arn;

-- As before: an API key pasted here by mistake is refused. A new provider also needs a rule here,
-- and a place in the check of secret_provider.
ALTER TABLE connectors ADD CONSTRAINT secret_ref_is_a_pointer CHECK (
    CASE secret_provider
        WHEN 'aws_secrets_manager' THEN
            secret_ref IS NOT NULL
            AND secret_ref ~ '^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@!-]+$'
            AND secret_settings ->> 'role_arn' IS NOT NULL
            AND secret_settings ->> 'role_arn' ~ '^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$'
            AND secret_settings - 'role_arn' = '{}'
        WHEN 'local_env' THEN
            secret_ref IS NOT NULL AND secret_ref ~ '^ZTG_SECRET_[A-Z0-9_]+$' AND secret_settings = '{}'
        ELSE secret_ref IS NULL AND secret_settings = '{}'
    END
);
