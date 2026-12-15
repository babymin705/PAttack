<?php

namespace PAttack;

use DateTimeImmutable;
use PDO;

/**
 * Remembers the last log id scanned for each source.
 */
final class StateStore
{
    /** @var PDO */
    private $pdo;
    /** @var string */
    private $table;

    public function __construct(PDO $pdo, string $table)
    {
        $this->pdo = $pdo;
        $this->table = Database::ident($table);
    }

    public function get(string $source): ?int
    {
        $stmt = $this->pdo->prepare('SELECT last_id FROM ' . $this->table . ' WHERE source = :s');
        $stmt->execute([':s' => $source]);
        $value = $stmt->fetchColumn();
        return $value === false ? null : (int) $value;
    }

    public function set(string $source, int $lastId, DateTimeImmutable $now): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO ' . $this->table . ' (source, last_id, last_run_at) VALUES (:s, :id, :t)'
            . ' ON DUPLICATE KEY UPDATE last_id = VALUES(last_id), last_run_at = VALUES(last_run_at)'
        );
        $stmt->execute([':s' => $source, ':id' => $lastId, ':t' => $now->format('Y-m-d H:i:s')]);
    }
}
