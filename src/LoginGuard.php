<?php

namespace PAttack;

use DateTimeImmutable;
use DateTimeZone;
use PDO;

/**
 * Drop-in check for your application's login flow.
 *
 *   $guard = new \PAttack\LoginGuard($pdo);            // same database as the logs
 *   $block = $guard->check($clientIp, $username);
 *   if ($block !== null) {
 *       http_response_code(429);
 *       exit('Too many attempts. Try again later.');
 *   }
 *
 * Call it before checking the password, so a blocked attacker learns nothing.
 */
final class LoginGuard
{
    /** @var PDO */
    private $pdo;
    /** @var string */
    private $table;
    /** @var DateTimeZone */
    private $tz;

    public function __construct(PDO $pdo, string $table = 'pattack_blocklist', ?string $timezone = null)
    {
        $this->pdo = $pdo;
        $this->table = Database::ident($table);
        $this->tz = new DateTimeZone($timezone ?? date_default_timezone_get());
    }

    /**
     * Returns the active block row (subject_type, subject_value, reason, expires_at)
     * for the IP or the account, or null when the login may go ahead.
     *
     * @param string|null $ip raw header value is fine, e.g. X-Forwarded-For
     * @param DateTimeImmutable|null $now defaults to the current time
     * @return array<string, mixed>|null
     */
    public function check(?string $ip, ?string $username, ?DateTimeImmutable $now = null): ?array
    {
        $conditions = [];
        $now = $now ?? new DateTimeImmutable('now', $this->tz);
        $params = [':now' => $now->setTimezone($this->tz)->format('Y-m-d H:i:s')];
        $ip = IpAddress::normalize($ip);
        if ($ip !== null) {
            $conditions[] = "(subject_type = 'ip' AND subject_value = :ip)";
            $params[':ip'] = $ip;
        }
        if ($username !== null && trim($username) !== '') {
            $conditions[] = "(subject_type = 'account' AND subject_value = :acc)";
            $params[':acc'] = strtolower(trim($username));
        }
        if ($conditions === []) {
            return null;
        }
        $stmt = $this->pdo->prepare(
            'SELECT subject_type, subject_value, reason, expires_at FROM ' . $this->table
            . ' WHERE (' . implode(' OR ', $conditions) . ')'
            . ' AND (expires_at IS NULL OR expires_at > :now) LIMIT 1'
        );
        $stmt->execute($params);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $row;
    }

    public function isBlocked(?string $ip, ?string $username, ?DateTimeImmutable $now = null): bool
    {
        return $this->check($ip, $username, $now) !== null;
    }
}
