<?php
/**
 * LoginGuard snippet: paste into your login handler (web login or API login).
 *
 * It refuses the login when the client IP or the account is on the PAttack
 * blocklist, BEFORE the password is checked, and writes failed attempts to
 * the audit log so the cron scanner can see them.
 *
 * Adjust the 4 marked lines (path, PDO, timezone, your own password check).
 */

require '/opt/pattack/autoload.php';                      // (1) where PAttack is installed

use PAttack\LoginGuard;

// (2) Your app's database connection: the same database that holds the logs
//     and the pattack_blocklist table.
$pdo = new PDO('mysql:host=127.0.0.1;dbname=app;charset=utf8mb4', 'app_user', 'secret', [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
]);

// (3) Must match 'timezone' in PAttack's config/config.php.
$guard = new LoginGuard($pdo, 'pattack_blocklist', 'Asia/Kuala_Lumpur');

$username = trim((string) ($_POST['username'] ?? ''));
$password = (string) ($_POST['password'] ?? '');
// Same header value you write to the log. LoginGuard takes the first valid IP
// from a list like "203.0.113.5, 10.0.0.1".
$ip = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '';

// --- 1. Blocked? Stop before touching the password. ---------------------------
$block = $guard->check($ip, $username);
if ($block !== null) {
    // Log it as a failed login, so an attack that keeps going keeps its block.
    writeAuditLog($pdo, $username, 'Login failed: blocked by PAttack', $ip);

    http_response_code(429); // Too Many Requests
    if ($block['expires_at'] !== null) {
        header('Retry-After: ' . max(60, strtotime((string) $block['expires_at']) - time()));
    }
    // Same message for IP and account blocks: do not tell an attacker which one.
    exit('Too many login attempts. Please try again later.');
}

// --- 2. Normal password check. ------------------------------------------------
$ok = checkPassword($pdo, $username, $password);                // (4) your own check

// --- 3. Log the result with messages the scanner's patterns recognise. --------
//     login_failed pattern matches "Login failed ...",
//     login_success pattern matches "Login success".
writeAuditLog($pdo, $username, $ok ? 'Login success' : 'Login failed: invalid password', $ip);

if (!$ok) {
    http_response_code(401);
    exit('Invalid username or password.');
}
// ... start the session as usual


/** Writes one row in the shape PAttack reads (see sql/assumed_app_logs.sql). */
function writeAuditLog(PDO $pdo, string $username, string $action, string $ip): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO audit_log (created_at, username, action, ip_address) VALUES (NOW(), ?, ?, ?)'
    );
    // NOW() uses the MySQL session time zone: make sure it matches PAttack's 'timezone'.
    $stmt->execute([$username === '' ? null : $username, $action, substr($ip, 0, 255)]);
}

/** Placeholder: replace with your application's real password check. */
function checkPassword(PDO $pdo, string $username, string $password): bool
{
    $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE username = ?');
    $stmt->execute([$username]);
    $hash = $stmt->fetchColumn();
    return is_string($hash) && password_verify($password, $hash);
}
