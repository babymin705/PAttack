# How PAttack works

## One run

1. **Lock.** `bin/scan.php` takes a file lock (`scan.lock_file`). If a previous run is still going, it exits with code 2.
2. **Read new rows.** For each enabled source (`audit_log`, `api_log`, ...) it reads rows with `id` greater than the cursor in `pattack_scan_state`, in batches of `scan.batch_size`, up to `scan.max_rows_per_run`. On the first run the cursor starts at the last row older than `scan.initial_lookback_minutes`.
3. **Normalise.** Each row becomes an `Event`: time, username, IP (the first valid address in the header value, ports and `Forwarded: for=` handled, IPv6 made canonical), message, group, and a type (`login_failed`, `login_success`, `other`) from the source's regular expressions.
4. **Context.** Window rules need to see a burst that started before this run. The scanner also loads the already-scanned rows from the longest rule window before the earliest new row. Context rows are counted but cannot trigger a finding on their own, so nothing is reported twice.
5. **Rules.** Every enabled rule looks at the new events plus context and returns findings.
6. **Save, block and move the cursor** in one database transaction. If anything fails, nothing is saved and the next run re-reads the same rows.
7. **Report** the new findings (log file, email, webhook) after the commit. A failing reporter is logged and does not undo the scan.

## Rules

### Night activity (`NightActivityRule`)

* The user's group comes from the log row's group column if mapped, otherwise from `group_lookup_sql` (cached per run). Group names are compared case-insensitively.
* Night windows may cross midnight (`22:00`–`06:00`). An event at 02:00 belongs to the night that started at 22:00 the day before, and `weekdays` is checked against that starting day, so "Mon–Fri nights" covers Friday 23:00–Saturday 06:00 but not Saturday night.
* One finding per user per night. Later runs in the same night add their events to it (`event_count`, `last_seen`) and do not send another report.

### Failed-login bursts (`FailedLoginRule`)

A sliding window over failed logins, grouped by a key:

| key | count | catches |
|---|---|---|
| `ip` | `distinct_accounts` | one IP trying many accounts (credential stuffing, password spraying) |
| `ip` | `attempts` | brute force from one IP |
| `account` | `attempts` | password guessing on one account |
| `account` | `distinct_ips` | one account attacked from many IPs (botnet) |
| `ip` or `account` | `attempts`, `window_seconds = 1` | several attempts at the same execution time, which only a script does |

The rule fires when the count inside any window of `window_seconds` reaches `threshold`. The finding includes the whole burst inside that window. After a finding, the same rule and subject are not reported again until a full window has passed since the end of the reported burst, so a long attack produces one finding per window rather than one per attempt. Usernames are compared case-insensitively.

## Blocking

* `pattack_blocklist` has one row per subject (`ip` or `account`) with `expires_at` (NULL = until removed by hand).
* A new finding for a subject that is still blocked only lengthens the block if the new end is later.
* A new block after an earlier one expired counts as a repeat: length × `blocking.repeat_multiplier` ^ (times blocked − 1), capped at `blocking.max_block_minutes`.
* Expired rows are deleted after `blocking.purge_after_days` so repeat counting still works for a while.
* Subjects on `allowlist.ips` (exact or CIDR) or `allowlist.accounts` are recorded with action `allowlisted` and never blocked.

## Tables

See `sql/schema.sql`. Times are stored as DATETIME in the configured `timezone`, the same zone the log timestamps are assumed to be in.

## Code map

| File | Role |
|---|---|
| `bin/scan.php` | cron entry point |
| `bin/unblock.php` | list and remove blocks |
| `src/Scanner.php` | one run, wiring from config |
| `src/LogSource.php` | reads and classifies one log table |
| `src/Rule/*` | detection rules |
| `src/Blocklist.php`, `src/LoginGuard.php` | write and check blocks |
| `src/FindingStore.php` | report table |
| `src/Reporter/*` | log file, email, webhook |
