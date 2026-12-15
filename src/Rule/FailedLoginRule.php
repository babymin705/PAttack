<?php

namespace PAttack\Rule;

use DateTimeImmutable;
use PAttack\Event;
use PAttack\Finding;

/**
 * Sliding-window counter over failed logins.
 *
 * Groups failed logins by a key (ip or account) and fires when, within
 * window_seconds, the count reaches the threshold. What is counted:
 *   attempts           every failed login
 *   distinct_accounts  different usernames (one IP trying many accounts)
 *   distinct_ips       different IPs (one account attacked from many places)
 *
 * window_seconds = 1 means "at the same execution time" (the same second).
 */
final class FailedLoginRule implements RuleInterface
{
    public const KEY_IP = 'ip';
    public const KEY_ACCOUNT = 'account';
    public const COUNT_ATTEMPTS = 'attempts';
    public const COUNT_DISTINCT_ACCOUNTS = 'distinct_accounts';
    public const COUNT_DISTINCT_IPS = 'distinct_ips';

    /** @var string */
    private $name;
    /** @var string */
    private $key;
    /** @var string */
    private $count;
    /** @var int */
    private $threshold;
    /** @var int */
    private $window;
    /** @var string */
    private $action;
    /** @var int */
    private $blockMinutes;
    /** @var string */
    private $severity;
    /** @var callable(string, string, string): ?DateTimeImmutable */
    private $previousFinding;

    /**
     * @param callable(string, string, string): ?DateTimeImmutable $previousFinding
     *        (rule, subjectType, subjectValue) => last_seen of the latest stored finding,
     *        so one burst is not reported again by the next cron run.
     */
    public function __construct(
        string $name,
        string $key,
        string $count,
        int $threshold,
        int $windowSeconds,
        string $action,
        int $blockMinutes,
        string $severity,
        callable $previousFinding
    ) {
        if (!in_array($key, [self::KEY_IP, self::KEY_ACCOUNT], true)) {
            throw new \InvalidArgumentException("Rule '$name': key must be ip or account, got '$key'");
        }
        if (!in_array($count, [self::COUNT_ATTEMPTS, self::COUNT_DISTINCT_ACCOUNTS, self::COUNT_DISTINCT_IPS], true)) {
            throw new \InvalidArgumentException("Rule '$name': count must be attempts, distinct_accounts or distinct_ips");
        }
        if ($threshold < 2 || $windowSeconds < 1) {
            throw new \InvalidArgumentException("Rule '$name': threshold must be >= 2 and window_seconds >= 1");
        }
        $this->name = $name;
        $this->key = $key;
        $this->count = $count;
        $this->threshold = $threshold;
        $this->window = $windowSeconds;
        $this->action = $action;
        $this->blockMinutes = $blockMinutes;
        $this->severity = $severity;
        $this->previousFinding = $previousFinding;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function lookbackSeconds(): int
    {
        return $this->window;
    }

    public function evaluate(array $newEvents, array $contextEvents): array
    {
        $newKeys = [];
        foreach ($newEvents as $e) {
            $newKeys[$e->key()] = true;
        }

        // Failed logins grouped by subject, context first, oldest first.
        /** @var array<string, Event[]> $bySubject */
        $bySubject = [];
        $seen = [];
        foreach (array_merge($contextEvents, $newEvents) as $e) {
            if ($e->type !== Event::LOGIN_FAILED || isset($seen[$e->key()])) {
                continue;
            }
            $seen[$e->key()] = true;
            $subject = $this->subjectOf($e);
            if ($subject === null) {
                continue;
            }
            $bySubject[$subject][] = $e;
        }

        $findings = [];
        foreach ($bySubject as $subject => $events) {
            usort($events, static function (Event $a, Event $b): int {
                return [$a->time, $a->source, $a->id] <=> [$b->time, $b->source, $b->id];
            });
            $lastFlagged = ($this->previousFinding)($this->name, $this->key, (string) $subject);
            $windowStart = 0;
            $n = count($events);
            for ($i = 0; $i < $n; $i++) {
                $t = $events[$i]->time->getTimestamp();
                while ($events[$windowStart]->time->getTimestamp() <= $t - $this->window) {
                    $windowStart++;
                }
                // Only a new event can trigger: context alone was judged last run.
                if (!isset($newKeys[$events[$i]->key()])) {
                    continue;
                }
                // Already reported a burst ending inside this window.
                if ($lastFlagged !== null && $lastFlagged->getTimestamp() > $t - $this->window) {
                    continue;
                }
                $window = array_slice($events, $windowStart, $i - $windowStart + 1);
                $value = $this->measure($window);
                if ($value < $this->threshold) {
                    continue;
                }
                // Take in the rest of the burst that falls inside the same window.
                $j = $i + 1;
                while ($j < $n && $events[$j]->time->getTimestamp() < $events[$windowStart]->time->getTimestamp() + $this->window) {
                    $j++;
                }
                $burst = array_slice($events, $windowStart, $j - $windowStart);
                $findings[] = $this->finding((string) $subject, $burst);
                $lastFlagged = $burst[count($burst) - 1]->time;
                $i = $j - 1;
            }
        }
        return $findings;
    }

    private function subjectOf(Event $e): ?string
    {
        if ($this->key === self::KEY_IP) {
            return $e->ip;
        }
        return $e->username === null ? null : strtolower($e->username);
    }

    /** @param Event[] $events */
    private function measure(array $events): int
    {
        if ($this->count === self::COUNT_ATTEMPTS) {
            return count($events);
        }
        $values = [];
        foreach ($events as $e) {
            $v = $this->count === self::COUNT_DISTINCT_ACCOUNTS
                ? ($e->username === null ? null : strtolower($e->username))
                : $e->ip;
            if ($v !== null) {
                $values[$v] = true;
            }
        }
        return count($values);
    }

    /** @param Event[] $events */
    private function finding(string $subject, array $events): Finding
    {
        $what = [
            self::COUNT_ATTEMPTS          => count($events) . ' failed logins',
            self::COUNT_DISTINCT_ACCOUNTS => 'failed logins on ' . $this->measure($events) . ' different accounts',
            self::COUNT_DISTINCT_IPS      => 'failed logins from ' . $this->measure($events) . ' different IPs',
        ][$this->count];
        $span = $this->window === 1 ? 'at the same second' : 'within ' . self::duration($this->window);
        $summary = sprintf(
            '%s %s: %s %s (%s to %s)',
            $this->key === self::KEY_IP ? 'IP' : 'Account',
            $subject,
            $what,
            $span,
            $events[0]->time->format('Y-m-d H:i:s'),
            $events[count($events) - 1]->time->format('H:i:s')
        );
        return new Finding(
            $this->name,
            $this->severity,
            $this->key,
            $subject,
            $summary,
            $events,
            $this->action,
            $this->blockMinutes
        );
    }

    private static function duration(int $seconds): string
    {
        if ($seconds % 3600 === 0) {
            return ($seconds / 3600) . ' h';
        }
        if ($seconds % 60 === 0) {
            return ($seconds / 60) . ' min';
        }
        return $seconds . ' s';
    }
}
