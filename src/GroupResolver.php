<?php

namespace PAttack;

use PDO;

/**
 * Looks up a user's group with the configured SQL, cached for the run.
 */
final class GroupResolver
{
    /** @var PDO|null */
    private $pdo;
    /** @var string|null */
    private $sql;
    /** @var array<string, string|null> */
    private $cache = [];

    public function __construct(?PDO $pdo, ?string $sql)
    {
        $this->pdo = $pdo;
        $this->sql = ($sql === null || trim($sql) === '') ? null : $sql;
    }

    public function __invoke(string $username): ?string
    {
        if ($this->pdo === null || $this->sql === null) {
            return null;
        }
        if (!array_key_exists($username, $this->cache)) {
            $stmt = $this->pdo->prepare($this->sql);
            $stmt->execute([':username' => $username]);
            $value = $stmt->fetchColumn();
            $this->cache[$username] = ($value === false || $value === null) ? null : (string) $value;
        }
        return $this->cache[$username];
    }
}
