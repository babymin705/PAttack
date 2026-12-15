<?php

namespace PAttack;

use DateTimeImmutable;
use PDO;

/**
 * Saves findings to the findings table (the report table).
 */
final class FindingStore
{
    /** @var PDO */
    private $pdo;
    /** @var string */
    private $table;
    /** @var int */
    private $maxSampleEvents;

    public function __construct(PDO $pdo, string $table, int $maxSampleEvents = 20)
    {
        $this->pdo = $pdo;
        $this->table = Database::ident($table);
        $this->maxSampleEvents = $maxSampleEvents;
    }

    /**
     * The latest last_seen of a finding for this rule and subject, or null.
     */
    public function lastSeen(string $rule, string $subjectType, string $subjectValue): ?DateTimeImmutable
    {
        $stmt = $this->pdo->prepare(
            'SELECT MAX(last_seen) FROM ' . $this->table
            . ' WHERE rule = :r AND subject_type = :t AND subject_value = :v'
        );
        $stmt->execute([':r' => $rule, ':t' => $subjectType, ':v' => $subjectValue]);
        $value = $stmt->fetchColumn();
        return ($value === false || $value === null) ? null : new DateTimeImmutable((string) $value);
    }

    /**
     * Insert the finding, or extend an existing one when the finding asks to merge.
     * Sets $finding->id and $finding->merged.
     */
    public function save(Finding $finding, string $action, DateTimeImmutable $now): void
    {
        if ($finding->mergeSince !== null && $this->tryMerge($finding)) {
            return;
        }
        $stmt = $this->pdo->prepare(
            'INSERT INTO ' . $this->table
            . ' (rule, severity, subject_type, subject_value, summary, event_count, first_seen, last_seen, action, details, detected_at)'
            . ' VALUES (:rule, :sev, :st, :sv, :sum, :cnt, :first, :last, :act, :det, :now)'
        );
        $stmt->execute([
            ':rule'  => $finding->rule,
            ':sev'   => $finding->severity,
            ':st'    => $finding->subjectType,
            ':sv'    => mb_substr($finding->subjectValue, 0, 255),
            ':sum'   => mb_substr($finding->summary, 0, 500),
            ':cnt'   => $finding->eventCount(),
            ':first' => $finding->firstSeen()->format('Y-m-d H:i:s'),
            ':last'  => $finding->lastSeen()->format('Y-m-d H:i:s'),
            ':act'   => $action,
            ':det'   => $this->details($finding),
            ':now'   => $now->format('Y-m-d H:i:s'),
        ]);
        $finding->id = (int) $this->pdo->lastInsertId();
    }

    private function tryMerge(Finding $finding): bool
    {
        $stmt = $this->pdo->prepare(
            'SELECT id FROM ' . $this->table
            . ' WHERE rule = :r AND subject_type = :t AND subject_value = :v AND last_seen >= :since'
            . ' ORDER BY last_seen DESC LIMIT 1'
        );
        $stmt->execute([
            ':r'     => $finding->rule,
            ':t'     => $finding->subjectType,
            ':v'     => $finding->subjectValue,
            ':since' => $finding->mergeSince->format('Y-m-d H:i:s'),
        ]);
        $id = $stmt->fetchColumn();
        if ($id === false) {
            return false;
        }
        $upd = $this->pdo->prepare(
            'UPDATE ' . $this->table . ' SET event_count = event_count + :cnt,'
            . ' last_seen = GREATEST(last_seen, :last) WHERE id = :id'
        );
        $upd->execute([
            ':cnt'  => $finding->eventCount(),
            ':last' => $finding->lastSeen()->format('Y-m-d H:i:s'),
            ':id'   => (int) $id,
        ]);
        $finding->id = (int) $id;
        $finding->merged = true;
        return true;
    }

    private function details(Finding $finding): string
    {
        $sample = array_slice($finding->events, 0, $this->maxSampleEvents);
        $json = json_encode([
            'event_count'    => $finding->eventCount(),
            'accounts'       => self::distinct($finding->events, 'username'),
            'ips'            => self::distinct($finding->events, 'ip'),
            'sample_events'  => array_map(static function (Event $e): array {
                return $e->toArray();
            }, $sample),
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        return $json === false ? '{}' : $json;
    }

    /**
     * @param Event[] $events
     * @return string[]
     */
    private static function distinct(array $events, string $field): array
    {
        $values = [];
        foreach ($events as $e) {
            if ($e->$field !== null) {
                $values[$e->$field] = true;
            }
        }
        return array_slice(array_keys($values), 0, 50);
    }
}
