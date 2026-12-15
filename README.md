# PAttack

A PHP cron job that watches your application's **audit log** and **API log**
(MySQL), reports abnormal activity and blocks abnormal logins.

Every run it reads only the log rows added since the last run, applies the
detection rules, saves what it finds to a report table, writes blocked IPs and
accounts to a blocklist table, and sends a report. Your login page checks the
blocklist before it checks the password.

```
 audit_log ─┐                         ┌─> pattack_findings   (report table)
            ├─> bin/scan.php (cron) ──┼─> pattack_blocklist  <── LoginGuard in your login flow
 api_log ───┘                         └─> email / log file / webhook
```

No runtime dependencies: PHP 7.4+ with PDO MySQL. Composer is only needed to run the tests.

## What it detects

| Rule | Default | Action |
|---|---|---|
| `night_activity` | Users in groups `staff`, `operator` doing anything between 22:00 and 06:00 | report |
| `ip_many_accounts` | One IP fails logins on 5+ different accounts within 10 min (credential stuffing) | block IP 60 min |
| `ip_brute_force` | One IP fails 10+ logins within 5 min | block IP 30 min |
| `account_brute_force` | One account fails 5+ logins within 5 min (password guessing) | block account 15 min |
| `account_many_ips` | One account fails from 4+ different IPs within 10 min | report |
| `ip_same_time` | 3+ failed logins from one IP at the same second (scripted) | block IP 60 min |
| `account_same_time` | 3+ failed logins on one account at the same second | block account 15 min |

Every threshold, window, action, block length and severity is in the config,
and you can add more `failed_login` rules by copying an entry. Failed
logins from the audit log and API log are counted together, so an attacker who
switches between the web login and the API is still caught.

A repeat offender is blocked for twice as long each time (configurable), up to
7 days. IPs and accounts on the allow-list are reported but never blocked.

## Install

```bash
git clone https://github.com/babymin705/PAttack.git /opt/pattack
cd /opt/pattack
cp config/config.example.php config/config.php    # then edit it
mysql -u root -p your_app_db < sql/schema.sql       # creates the 3 pattack_* tables
php bin/scan.php --dry-run                          # see what it would find; saves nothing
```

### 1. Map your log tables

The real table and column names go in `config/config.php` under `sources`.
`sql/assumed_app_logs.sql` shows the shape PAttack assumes:

| logical column | meaning | required |
|---|---|---|
| `id` | auto-increment primary key (used as the scan cursor) | yes |
| `created_at` | DATETIME of the action | yes |
| `message` | the action message | yes |
| `username` | account name or id | for account rules and night rule |
| `ip` | client IP from the request header | for IP rules |
| `group` | user group | optional, see below |

Each source has two regular expressions, `login_failed` and `login_success`,
that recognise logins from the message text. Adjust them to the messages your
application writes; run `--dry-run` to check.

If the log rows do not carry the user's group, set
`rules.night_activity.group_lookup_sql` to a query that returns it, for example
`SELECT role FROM users WHERE username = :username`.

Recommended index for each log table, so the scan stays fast:
`CREATE INDEX idx_created_at ON audit_log (created_at);` (the `id` primary key is already indexed).

### 2. Set up cron

Run every minute as a user that can read the config:

```cron
* * * * * php /opt/pattack/bin/scan.php --quiet >> /var/log/pattack-cron.log 2>&1
```

A lock file stops two runs overlapping; a run that finds another still going
exits with code 2. Exit code 1 means an error (printed to stderr).
The first run looks back `scan.initial_lookback_minutes` (60 by default) and
then continues from where it stopped, so a missed run loses nothing.

### 3. Check the blocklist in your login flow

```php
require '/opt/pattack/autoload.php';

$guard = new \PAttack\LoginGuard($pdo, 'pattack_blocklist', 'Asia/Kuala_Lumpur');
$ip    = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'];

if ($guard->isBlocked($ip, $_POST['username'] ?? null)) {
    http_response_code(429);
    exit('Too many login attempts. Please try again later.');
}
// ... check the password as usual, and keep writing the audit log row
```

A complete login handler (block check, password check, logging) is in
[examples/login_guard.php](examples/login_guard.php).

Not PHP, or prefer SQL? The same check is:

```sql
SELECT 1 FROM pattack_blocklist
WHERE ((subject_type = 'ip' AND subject_value = ?) OR (subject_type = 'account' AND subject_value = LOWER(?)))
  AND (expires_at IS NULL OR expires_at > ?)   -- pass the current time in the configured time zone
LIMIT 1;
```

Keep logging blocked attempts as failed logins: that is how a continuing
attack gets its block extended.

### 4. Reports

* `pattack_findings` always holds every finding, with sample log rows in `details` (JSON).
* `report.log_file`: one line per finding (default `var/pattack.log`).
* `report.email`: one digest per run through PHP `mail()`, filtered by `min_severity`.
* `report.webhook`: JSON `{"text": ...}` POST for Slack, Teams or Discord.

A night-activity finding is made once per user per night; later activity the
same night adds to it instead of sending another email.

### Unblocking

```bash
php bin/unblock.php --list
php bin/unblock.php --ip=203.0.113.50
php bin/unblock.php --account=alice
```

## Security notes

* **Trusting the IP header.** `X-Forwarded-For` can be forged by the client
  unless your proxy or load balancer overwrites it. If the app sits behind one
  proxy that appends the real address, set `ip.take` to `last`. If an attacker
  can choose their logged IP, IP rules can be dodged, and account rules still apply.
* **Account blocks can lock out the real user.** An attacker who knows a
  username can keep that account blocked. The account block lengths are short
  on purpose (15 min). For high-value accounts, consider `action => 'report'`
  for `account_*` rules and rely on IP rules plus MFA.
* The cron only sees what is logged. If the app does not write failed logins
  to a log table, the failed-login rules cannot fire.
* The config file contains the database password; keep it readable only by the
  cron user (`chmod 600 config/config.php`). Give that DB user SELECT on the
  log tables and full access only to the three `pattack_*` tables.

## Tests

```bash
composer install
vendor/bin/phpunit --testsuite unit

# integration tests seed sample logs into a real, empty MySQL/MariaDB database
# (they drop and re-create audit_log, api_log, users and the pattack_* tables there)
PATTACK_TEST_DSN="mysql:host=127.0.0.1;dbname=pattack_test;charset=utf8mb4" \
PATTACK_TEST_USER=pattack PATTACK_TEST_PASS=secret vendor/bin/phpunit
```

More on how detection works: [docs/design.md](docs/design.md).
