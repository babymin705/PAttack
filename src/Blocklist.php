<?php

namespace PAttack;

use DateTimeImmutable;
use PDO;

/**
 * The blocklist table that the login flow checks.
 */
final class Blocklist
{
    /** @var PDO */
    private $pdo;
    /** @var string */
    private $table;
    /** @var float */
    private $repeatMultiplier;
    /** @var int */
    private $maxMinutes;

    public function __construct(PDO $pdo, string $table, float $repeatMultiplier = 1.0, int $maxMinutes = 0)
    {
        $this->pdo = $pdo;
        $this->table = Database::ident($table);
        $this->repeatMultiplier = max(1.0, $repeatMultiplier);
        $this->maxMinutes = max(0, $maxMinutes);
    }

    /**
     * Block a subject. $minutes = 0 blocks until someone removes the row.
     *
     * If the subject is still blocked, the block is kept and only lengthened
     * when the new block would end later. If an earlier block has expired,
     * this is a repeat offence and the length is multiplied (block_count times).
     *
     * @return DateTimeImmutable|null when the block ends (null = no end)
     */
    public function block(
        string $type,
        string $value,
        int $minutes,
        string $reason,
        string $rule,
        ?int $findingId,
        DateTimeImmutable $now
    ): ?DateTimeImmutable {
        $value = mb_substr($value, 0, 255);
        $stmt = $this->pdo->prepare(
            'SELECT id, block_count, expires_at FROM ' . $this->table
            . ' WHERE subject_type = :t AND subject_value = :v FOR UPDATE'
        );
        $stmt->execute([':t' => $type, ':v' => $value]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);

        $nowStr = $now->format('Y-m-d H:i:s');
        if ($row === false) {
            $expires = $this->expiry($now, $minutes, 1);
            $ins = $this->pdo->prepare(
                'INSERT INTO ' . $this->table
                . ' (subject_type, subject_value, reason, rule, finding_id, block_count, created_at, updated_at, expires_at)'
                . ' VALUES (:t, :v, :reason, :rule, :fid, 1, :now, :now2, :exp)'
            );
            $ins->execute([
                ':t' => $type, ':v' => $value, ':reason' => mb_substr($reason, 0, 500), ':rule' => $rule,
                ':fid' => $findingId, ':now' => $nowStr, ':now2' => $nowStr,
                ':exp' => $expires === null ? null : $expires->format('Y-m-d H:i:s'),
            ]);
            return $expires;
        }

        $current = $row['expires_at'] === null ? null : new DateTimeImmutable((string) $row['expires_at']);
        $stillActive = $current === null || $current > $now;
        if ($stillActive) {
            $candidate = $this->expiry($now, $minutes, 1);
            if ($current === null) {
                return null; // already blocked with no end
            }
            $expires = ($candidate === null || $candidate > $current) ? $candidate : $current;
            $count = (int) $row['block_count'];
        } else {
            $count = (int) $row['block_count'] + 1;
            $expires = $this->expiry($now, $minutes, $count);
        }

        $upd = $this->pdo->prepare(
            'UPDATE ' . $this->table . ' SET reason = :reason, rule = :rule, finding_id = :fid,'
            . ' block_count = :cnt, updated_at = :now, expires_at = :exp WHERE id = :id'
        );
        $upd->execute([
            ':reason' => mb_substr($reason, 0, 500), ':rule' => $rule, ':fid' => $findingId,
            ':cnt' => $count, ':now' => $nowStr,
            ':exp' => $expires === null ? null : $expires->format('Y-m-d H:i:s'),
            ':id' => (int) $row['id'],
        ]);
        return $expires;
    }

    private function expiry(DateTimeImmutable $now, int $minutes, int $blockCount): ?DateTimeImmutable
    {
        if ($minutes <= 0) {
            return null;
        }
        $length = $minutes * ($this->repeatMultiplier ** max(0, $blockCount - 1));
        if ($this->maxMinutes > 0) {
            $length = min($length, $this->maxMinutes);
        }
        return $now->modify('+' . (int) round($length) . ' minutes');
    }

    /**
     * Delete blocks that ended more than $days ago (keeps recent ones for escalation).
     */
    public function purgeExpired(DateTimeImmutable $now, int $days): int
    {
        if ($days <= 0) {
            return 0;
        }
        $stmt = $this->pdo->prepare(
            'DELETE FROM ' . $this->table . ' WHERE expires_at IS NOT NULL AND expires_at < :cutoff'
        );
        $stmt->execute([':cutoff' => $now->modify("-$days days")->format('Y-m-d H:i:s')]);
        return $stmt->rowCount();
    }
}
