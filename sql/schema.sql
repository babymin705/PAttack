-- PAttack tables (MySQL 5.7+ / MariaDB 10.3+).
-- Run once in the same database as your application logs:
--   mysql -u <user> -p <database> < sql/schema.sql
-- The table names below are the defaults; if you change them in
-- config/config.php, change them here too.

-- Where each log source was read up to, so every cron run only scans new rows.
CREATE TABLE IF NOT EXISTS pattack_scan_state (
    source      VARCHAR(64)     NOT NULL,
    last_id     BIGINT UNSIGNED NOT NULL DEFAULT 0,
    last_run_at DATETIME        NULL,
    PRIMARY KEY (source)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Every abnormal activity that a rule detected. This is also the report table.
CREATE TABLE IF NOT EXISTS pattack_findings (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    rule          VARCHAR(64)     NOT NULL,
    severity      VARCHAR(16)     NOT NULL,           -- low | medium | high
    subject_type  VARCHAR(16)     NOT NULL,           -- ip | account
    subject_value VARCHAR(255)    NOT NULL,
    summary       VARCHAR(500)    NOT NULL,
    event_count   INT UNSIGNED    NOT NULL DEFAULT 0,
    first_seen    DATETIME        NOT NULL,
    last_seen     DATETIME        NOT NULL,
    action        VARCHAR(16)     NOT NULL,           -- report | block | allowlisted
    details       TEXT            NULL,               -- JSON: sample log rows, counts
    detected_at   DATETIME        NOT NULL,
    PRIMARY KEY (id),
    KEY idx_rule_subject (rule, subject_type, subject_value, last_seen),
    KEY idx_detected_at (detected_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Blocked IPs and accounts. Your login flow checks this table
-- (see src/LoginGuard.php). expires_at NULL means blocked until removed by hand.
CREATE TABLE IF NOT EXISTS pattack_blocklist (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    subject_type  VARCHAR(16)     NOT NULL,           -- ip | account
    subject_value VARCHAR(255)    NOT NULL,
    reason        VARCHAR(500)    NOT NULL,
    rule          VARCHAR(64)     NOT NULL,
    finding_id    BIGINT UNSIGNED NULL,
    block_count   INT UNSIGNED    NOT NULL DEFAULT 1, -- how many times it was blocked
    created_at    DATETIME        NOT NULL,
    updated_at    DATETIME        NOT NULL,
    expires_at    DATETIME        NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_subject (subject_type, subject_value),
    KEY idx_expires_at (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
