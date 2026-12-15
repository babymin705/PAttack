<?php

namespace PAttack;

use DateTimeImmutable;

/**
 * One abnormal activity detected by a rule.
 */
final class Finding
{
    public const ACTION_REPORT = 'report';
    public const ACTION_BLOCK = 'block';
    public const ACTION_ALLOWLISTED = 'allowlisted';

    /** @var string */
    public $rule;
    /** @var string low | medium | high */
    public $severity;
    /** @var string ip | account */
    public $subjectType;
    /** @var string */
    public $subjectValue;
    /** @var string */
    public $summary;
    /** @var Event[] */
    public $events;
    /** @var string action the rule asks for: report | block */
    public $action;
    /** @var int block length in minutes, 0 = until removed by hand */
    public $blockMinutes;
    /**
     * When set, a stored finding for the same rule and subject whose last_seen
     * is at or after this time is extended instead of a new finding being made.
     * @var DateTimeImmutable|null
     */
    public $mergeSince;
    /** @var int|null id in the findings table once saved */
    public $id;
    /** @var bool true when this finding was merged into an existing one */
    public $merged = false;

    /**
     * @param Event[] $events
     */
    public function __construct(
        string $rule,
        string $severity,
        string $subjectType,
        string $subjectValue,
        string $summary,
        array $events,
        string $action,
        int $blockMinutes = 0,
        ?DateTimeImmutable $mergeSince = null
    ) {
        if ($events === []) {
            throw new \InvalidArgumentException('A finding needs at least one event.');
        }
        usort($events, static function (Event $a, Event $b): int {
            return [$a->time, $a->source, $a->id] <=> [$b->time, $b->source, $b->id];
        });
        $this->rule = $rule;
        $this->severity = $severity;
        $this->subjectType = $subjectType;
        $this->subjectValue = $subjectValue;
        $this->summary = $summary;
        $this->events = $events;
        $this->action = $action;
        $this->blockMinutes = $blockMinutes;
        $this->mergeSince = $mergeSince;
    }

    public function firstSeen(): DateTimeImmutable
    {
        return $this->events[0]->time;
    }

    public function lastSeen(): DateTimeImmutable
    {
        return $this->events[count($this->events) - 1]->time;
    }

    public function eventCount(): int
    {
        return count($this->events);
    }

    public static function severityRank(string $severity): int
    {
        $ranks = ['low' => 1, 'medium' => 2, 'high' => 3];
        return $ranks[strtolower($severity)] ?? 0;
    }
}
