<?php
/**
 * PAttack configuration.
 *
 * Copy this file to config/config.php and edit it. config/config.php is
 * git-ignored so that database passwords never get committed.
 * Every value can be left out; missing keys fall back to these defaults.
 */
return [
    // Time zone that the log timestamps are written in, and that night hours use.
    'timezone' => 'Asia/Kuala_Lumpur',

    'database' => [
        'dsn'      => 'mysql:host=127.0.0.1;port=3306;dbname=app;charset=utf8mb4',
        'username' => 'pattack',
        'password' => 'change-me',
    ],

    // PAttack's own tables (sql/schema.sql).
    'tables' => [
        'state'     => 'pattack_scan_state',
        'findings'  => 'pattack_findings',
        'blocklist' => 'pattack_blocklist',
    ],

    // The log tables to monitor. Map your real table and column names here.
    'sources' => [
        'audit_log' => [
            'enabled' => true,
            'table'   => 'audit_log',
            'columns' => [
                'id'         => 'id',          // auto-increment primary key
                'created_at' => 'created_at',  // DATETIME of the action
                'username'   => 'username',    // account name or id
                'message'    => 'action',      // the action message
                'ip'         => 'ip_address',  // IP from the request header
                'group'      => 'user_group',  // optional: null if the log has no group column
            ],
            // Regular expressions run against the message to recognise logins.
            'patterns' => [
                'login_failed'  => '/login\s*(failed|failure)|invalid\s+(password|credentials)|authentication\s+failed/i',
                'login_success' => '/login\s*(success|successful|ok)|logged\s+in/i',
            ],
        ],
        'api_log' => [
            'enabled' => true,
            'table'   => 'api_log',
            'columns' => [
                'id'         => 'id',
                'created_at' => 'created_at',
                'username'   => 'username',
                'message'    => 'message',
                'ip'         => 'ip_address',
                'group'      => null,
            ],
            'patterns' => [
                'login_failed'  => '#/(api/)?(login|auth|token)\b.*\b(401|403)\b|login\s*failed|invalid\s+(token|credentials)#i',
                'login_success' => '#/(api/)?(login|auth|token)\b.*\b200\b#i',
            ],
        ],
    ],

    'scan' => [
        // First run only: how far back to look before the cursor exists.
        'initial_lookback_minutes' => 60,
        // Rows read per query, and the most rows one run will read per source.
        'batch_size'   => 5000,
        'max_rows_per_run' => 200000,
        // Lock file that stops two cron runs overlapping.
        'lock_file' => sys_get_temp_dir() . '/pattack-scan.lock',
    ],

    // How to read the IP column. Header values like "203.0.113.5, 10.0.0.1"
    // (X-Forwarded-For) are split and the first valid IP is used.
    'ip' => [
        'take' => 'first', // first | last
    ],

    // IPs / CIDR ranges and accounts that are reported but never blocked
    // (office network, monitoring, service accounts).
    'allowlist' => [
        'ips'      => ['127.0.0.1', '::1'],
        'accounts' => [],
    ],

    'rules' => [
        // Users in these groups must not do anything during night hours.
        'night_activity' => [
            'enabled'      => true,
            'groups'       => ['staff', 'operator'],
            'start'        => '22:00',  // night starts (inclusive)
            'end'          => '06:00',  // night ends (exclusive); may wrap past midnight
            'weekdays'     => [1, 2, 3, 4, 5, 6, 7], // ISO days the rule applies: 1 = Monday
            // Where the group comes from when the log row has no group column.
            // Must return one column; :username is bound. null to only use the column.
            'group_lookup_sql' => 'SELECT user_group FROM users WHERE username = :username',
            'action'        => 'report', // report | block
            'block_minutes' => 0,        // when action = block; 0 = until removed by hand
            'severity'      => 'medium',
        ],

        // Failed-login bursts. Each entry is one rule instance:
        //   key:   what is counted per subject: ip | account
        //   count: attempts | distinct_accounts | distinct_ips
        //   threshold within window_seconds triggers the rule.
        'failed_login' => [
            // One IP failing logins on many different accounts (credential stuffing / spraying).
            'ip_many_accounts' => [
                'enabled' => true, 'key' => 'ip', 'count' => 'distinct_accounts',
                'threshold' => 5, 'window_seconds' => 600,
                'action' => 'block', 'block_minutes' => 60, 'severity' => 'high',
            ],
            // Many failures from one IP in a short time (brute force).
            'ip_brute_force' => [
                'enabled' => true, 'key' => 'ip', 'count' => 'attempts',
                'threshold' => 10, 'window_seconds' => 300,
                'action' => 'block', 'block_minutes' => 30, 'severity' => 'high',
            ],
            // Many failures on one account (password guessing).
            'account_brute_force' => [
                'enabled' => true, 'key' => 'account', 'count' => 'attempts',
                'threshold' => 5, 'window_seconds' => 300,
                'action' => 'block', 'block_minutes' => 15, 'severity' => 'high',
            ],
            // One account attacked from many IPs (distributed guessing).
            'account_many_ips' => [
                'enabled' => true, 'key' => 'account', 'count' => 'distinct_ips',
                'threshold' => 4, 'window_seconds' => 600,
                'action' => 'report', 'block_minutes' => 0, 'severity' => 'medium',
            ],
            // Several attempts at the same execution time (same second) from one IP: a script.
            'ip_same_time' => [
                'enabled' => true, 'key' => 'ip', 'count' => 'attempts',
                'threshold' => 3, 'window_seconds' => 1,
                'action' => 'block', 'block_minutes' => 60, 'severity' => 'high',
            ],
            // Several attempts at the same execution time on one account.
            'account_same_time' => [
                'enabled' => true, 'key' => 'account', 'count' => 'attempts',
                'threshold' => 3, 'window_seconds' => 1,
                'action' => 'block', 'block_minutes' => 15, 'severity' => 'high',
            ],
        ],
    ],

    // Repeat offenders: each new block of the same subject multiplies the
    // duration by this factor (1 = no escalation), up to max_block_minutes.
    'blocking' => [
        'repeat_multiplier' => 2,
        'max_block_minutes' => 7 * 24 * 60,
        // Expired blocks older than this are deleted (kept until then so repeats escalate).
        'purge_after_days'  => 30,
    ],

    'report' => [
        // Every finding is always saved to the findings table.
        // Plain-text log of each run's findings (null to turn off).
        'log_file' => __DIR__ . '/../var/pattack.log',
        'email' => [
            'enabled'      => false,
            'to'           => ['security@example.com'],
            'from'         => 'pattack@example.com',
            'subject'      => '[PAttack] %d abnormal activities detected',
            'min_severity' => 'medium', // low | medium | high
        ],
        // Optional JSON POST (Slack/Teams/Discord-compatible "text" field).
        'webhook' => [
            'enabled'      => false,
            'url'          => '',
            'min_severity' => 'high',
        ],
    ],
];
