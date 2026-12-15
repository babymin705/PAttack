<?php

namespace PAttack;

use DateTimeImmutable;
use DateTimeZone;
use PDO;

/**
 * Reads one monitored log table (audit log, API log, ...) as Events.
 */
final class LogSource
{
    /** @var string */
    private $name;
    /** @var PDO */
    private $pdo;
    /** @var string quoted table name */
    private $table;
    /** @var array<string, string|null> logical column => quoted column (or null) */
    private $cols;
    /** @var array<string, string> event type => regex */
    private $patterns;
    /** @var string */
    private $ipTake;
    /** @var DateTimeZone */
    private $tz;

    /**
     * @param array<string, mixed> $settings one entry of config "sources"
     */
    public function __construct(string $name, PDO $pdo, array $settings, string $ipTake, DateTimeZone $tz)
    {
        $this->name = $name;
        $this->pdo = $pdo;
        $this->table = Database::ident((string) $settings['table']);
        $this->cols = [];
        foreach (['id', 'created_at', 'username', 'message', 'ip', 'group'] as $logical) {
            $col = $settings['columns'][$logical] ?? null;
            if ($col === null || $col === '') {
                if (in_array($logical, ['id', 'created_at', 'message'], true)) {
                    throw new \InvalidArgumentException("Source '$name' must map the '$logical' column.");
                }
                $this->cols[$logical] = null;
            } else {
                $this->cols[$logical] = Database::ident((string) $col);
            }
        }
        $this->patterns = [];
        foreach ((array) ($settings['patterns'] ?? []) as $type => $regex) {
            if ($regex !== null && $regex !== '') {
                if (@preg_match((string) $regex, '') === false) {
                    throw new \InvalidArgumentException("Source '$name' has an invalid '$type' pattern: $regex");
                }
                $this->patterns[(string) $type] = (string) $regex;
            }
        }
        $this->ipTake = $ipTake;
        $this->tz = $tz;
    }

    public function name(): string
    {
        return $this->name;
    }

    /**
     * Rows with id greater than $afterId, oldest first.
     *
     * @return Event[]
     */
    public function fetchAfter(int $afterId, int $limit): array
    {
        $sql = $this->select() . ' WHERE ' . $this->cols['id'] . ' > :after'
            . ' ORDER BY ' . $this->cols['id'] . ' ASC LIMIT ' . max(1, $limit);
        $stmt = $this->pdo->prepare($sql);
        $stmt->bindValue(':after', $afterId, PDO::PARAM_INT);
        $stmt->execute();
        return $this->toEvents($stmt->fetchAll(PDO::FETCH_ASSOC));
    }

    /**
     * Rows already scanned (id <= $upToId) that happened at or after $since.
     * Used as context so a burst that straddles two cron runs is still seen.
     *
     * @return Event[]
     */
    public function fetchContext(DateTimeImmutable $since, int $upToId, int $limit): array
    {
        $sql = $this->select()
            . ' WHERE ' . $this->cols['created_at'] . ' >= :since AND ' . $this->cols['id'] . ' <= :upto'
            . ' ORDER BY ' . $this->cols['id'] . ' DESC LIMIT ' . max(1, $limit);
        $stmt = $this->pdo->prepare($sql);
        $stmt->bindValue(':since', $since->setTimezone($this->tz)->format('Y-m-d H:i:s'));
        $stmt->bindValue(':upto', $upToId, PDO::PARAM_INT);
        $stmt->execute();
        return array_reverse($this->toEvents($stmt->fetchAll(PDO::FETCH_ASSOC)));
    }

    /**
     * Where to start on the very first run: the last id older than $since.
     */
    public function initialCursor(DateTimeImmutable $since): int
    {
        $sql = 'SELECT MAX(' . $this->cols['id'] . ') FROM ' . $this->table
            . ' WHERE ' . $this->cols['created_at'] . ' < :since';
        $stmt = $this->pdo->prepare($sql);
        $stmt->bindValue(':since', $since->setTimezone($this->tz)->format('Y-m-d H:i:s'));
        $stmt->execute();
        return (int) $stmt->fetchColumn();
    }

    /**
     * Classify a message with this source's patterns.
     */
    public function classify(string $message): string
    {
        // Failed is checked first: "login failed" must never count as a success.
        foreach ([Event::LOGIN_FAILED, Event::LOGIN_SUCCESS] as $type) {
            if (isset($this->patterns[$type]) && preg_match($this->patterns[$type], $message)) {
                return $type;
            }
        }
        return Event::OTHER;
    }

    private function select(): string
    {
        $fields = [];
        foreach ($this->cols as $logical => $col) {
            $fields[] = ($col === null ? 'NULL' : $col) . ' AS ' . Database::ident('pa_' . $logical);
        }
        return 'SELECT ' . implode(', ', $fields) . ' FROM ' . $this->table;
    }

    /**
     * @param array<int, array<string, mixed>> $rows
     * @return Event[]
     */
    private function toEvents(array $rows): array
    {
        $events = [];
        foreach ($rows as $row) {
            $message = (string) ($row['pa_message'] ?? '');
            try {
                $time = new DateTimeImmutable((string) $row['pa_created_at'], $this->tz);
            } catch (\Exception $e) {
                continue; // unreadable timestamp: skip the row rather than stop the scan
            }
            $events[] = new Event(
                $this->name,
                (int) $row['pa_id'],
                $time,
                $row['pa_username'] === null ? null : (string) $row['pa_username'],
                IpAddress::normalize($row['pa_ip'] === null ? null : (string) $row['pa_ip'], $this->ipTake),
                $message,
                $row['pa_group'] === null ? null : (string) $row['pa_group'],
                $this->classify($message)
            );
        }
        return $events;
    }
}
