<?php

namespace PAttack\Rule;

use DateTimeImmutable;
use PAttack\Event;
use PAttack\Finding;

/**
 * Flags any activity by users of restricted groups during night hours.
 * One finding per user per night: later runs in the same night extend it.
 */
final class NightActivityRule implements RuleInterface
{
    /** @var string[] lower-cased group names */
    private $groups;
    /** @var int minutes after midnight */
    private $start;
    /** @var int minutes after midnight */
    private $end;
    /** @var int[] ISO weekdays (1 = Monday) the night may start on */
    private $weekdays;
    /** @var callable(string): ?string username => group */
    private $groupResolver;
    /** @var string */
    private $action;
    /** @var int */
    private $blockMinutes;
    /** @var string */
    private $severity;

    /**
     * @param string[] $groups
     * @param int[] $weekdays
     * @param callable(string): ?string $groupResolver used when the log row has no group
     */
    public function __construct(
        array $groups,
        string $start,
        string $end,
        array $weekdays,
        callable $groupResolver,
        string $action = Finding::ACTION_REPORT,
        int $blockMinutes = 0,
        string $severity = 'medium'
    ) {
        $this->groups = array_map(static function ($g): string {
            return strtolower(trim((string) $g));
        }, $groups);
        $this->start = self::minutes($start);
        $this->end = self::minutes($end);
        $this->weekdays = array_map('intval', $weekdays === [] ? [1, 2, 3, 4, 5, 6, 7] : $weekdays);
        $this->groupResolver = $groupResolver;
        $this->action = $action;
        $this->blockMinutes = $blockMinutes;
        $this->severity = $severity;
    }

    public function name(): string
    {
        return 'night_activity';
    }

    public function lookbackSeconds(): int
    {
        return 0;
    }

    public function evaluate(array $newEvents, array $contextEvents): array
    {
        /** @var array<string, array{group: string, night: DateTimeImmutable, events: Event[]}> $byUserNight */
        $byUserNight = [];
        foreach ($newEvents as $event) {
            if ($event->username === null) {
                continue;
            }
            $nightStart = $this->nightStart($event->time);
            if ($nightStart === null) {
                continue;
            }
            $group = $event->group ?? ($this->groupResolver)($event->username);
            if ($group === null || !in_array(strtolower(trim($group)), $this->groups, true)) {
                continue;
            }
            $key = strtolower($event->username) . '|' . $nightStart->format('Y-m-d H:i');
            if (!isset($byUserNight[$key])) {
                $byUserNight[$key] = ['group' => $group, 'night' => $nightStart, 'events' => []];
            }
            $byUserNight[$key]['events'][] = $event;
        }

        $findings = [];
        foreach ($byUserNight as $item) {
            $events = $item['events'];
            $user = $events[0]->username;
            $findings[] = new Finding(
                $this->name(),
                $this->severity,
                'account',
                strtolower((string) $user),
                sprintf(
                    'User "%s" (group %s) performed %d action(s) during restricted night hours (%s-%s), first at %s',
                    $user,
                    $item['group'],
                    count($events),
                    self::hhmm($this->start),
                    self::hhmm($this->end),
                    $events[0]->time->format('Y-m-d H:i:s')
                ),
                $events,
                $this->action,
                $this->blockMinutes,
                $item['night']
            );
        }
        return $findings;
    }

    /**
     * Start of the night window that $time falls in, or null if it is daytime
     * or the night started on a weekday the rule does not cover.
     */
    public function nightStart(DateTimeImmutable $time): ?DateTimeImmutable
    {
        $minute = (int) $time->format('G') * 60 + (int) $time->format('i');
        $midnight = $time->setTime(0, 0, 0);
        if ($this->start === $this->end) {
            return null; // empty window
        }
        if ($this->start < $this->end) {
            // same-day window, e.g. 01:00-05:00
            if ($minute < $this->start || $minute >= $this->end) {
                return null;
            }
            $night = $midnight;
        } else {
            // window crosses midnight, e.g. 22:00-06:00
            if ($minute >= $this->start) {
                $night = $midnight;
            } elseif ($minute < $this->end) {
                $night = $midnight->modify('-1 day');
            } else {
                return null;
            }
        }
        if (!in_array((int) $night->format('N'), $this->weekdays, true)) {
            return null;
        }
        return $night->setTime(intdiv($this->start, 60), $this->start % 60, 0);
    }

    private static function minutes(string $hhmm): int
    {
        if (!preg_match('/^(\d{1,2}):(\d{2})$/', trim($hhmm), $m) || (int) $m[1] > 24 || (int) $m[2] > 59) {
            throw new \InvalidArgumentException("Night hours must look like HH:MM, got '$hhmm'");
        }
        return ((int) $m[1] * 60 + (int) $m[2]) % (24 * 60);
    }

    private static function hhmm(int $minutes): string
    {
        return sprintf('%02d:%02d', intdiv($minutes, 60), $minutes % 60);
    }
}
