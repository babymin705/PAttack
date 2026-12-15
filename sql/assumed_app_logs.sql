-- ASSUMED shape of the application's log tables.
-- PAttack does not need these exact names: every table and column name is
-- mapped in config/config.php (sources.*.table / sources.*.columns).
-- This file is used by the tests and as a reference when mapping your tables.

CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    created_at  DATETIME        NOT NULL,
    username    VARCHAR(255)    NULL,
    user_group  VARCHAR(64)     NULL,        -- optional; see night_activity.group_lookup_sql
    action      VARCHAR(1000)   NOT NULL,    -- e.g. "Login failed: invalid password"
    ip_address  VARCHAR(255)    NULL,        -- raw header value, may be "client, proxy1"
    PRIMARY KEY (id),
    KEY idx_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS api_log (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    created_at  DATETIME        NOT NULL,
    username    VARCHAR(255)    NULL,
    message     VARCHAR(1000)   NOT NULL,    -- e.g. "POST /api/login 401 Unauthorized"
    ip_address  VARCHAR(255)    NULL,
    PRIMARY KEY (id),
    KEY idx_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Optional: where user groups live, if the log rows do not carry the group.
CREATE TABLE IF NOT EXISTS users (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    username    VARCHAR(255)    NOT NULL,
    user_group  VARCHAR(64)     NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
