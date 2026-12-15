<?php

namespace PAttack\Tests\Unit;

use DateTimeImmutable;
use PAttack\Event;
use PAttack\Rule\FailedLoginRule;
use PHPUnit\Framework\TestCase;

final class FailedLoginRuleTest extends TestCase
{
    use EventFactory;

    private function rule(string $key, string $count, int $threshold, int $window, ?DateTimeImmutable $previous = null): FailedLoginRule
    {
        return new FailedLoginRule('t', $key, $count, $threshold, $window, 'block', 30, 'high', static function () use ($previous) {
            return $previous;
        });
    }

    public function testOneIpManyAccounts(): void
    {
        $events = [];
        foreach (['u1', 'u2', 'u3', 'u4'] as $i => $u) {
            $events[] = $this->ev("2026-12-15 10:0$i:00", $u, '6.6.6.6');
        }
        $rule = $this->rule('ip', 'distinct_accounts', 5, 600);
        self::assertSame([], $rule->evaluate($events, []), '4 accounts is under the threshold');

        $events[] = $this->ev('2026-12-15 10:05:00', 'u5', '6.6.6.6');
        $events[] = $this->ev('2026-12-15 10:05:00', 'u5', '7.7.7.7'); // other IP, not counted
        $events[] = $this->ev('2026-12-15 10:05:30', 'u6', '6.6.6.6', Event::LOGIN_SUCCESS); // not a failure
        $findings = $rule->evaluate($events, []);
        self::assertCount(1, $findings);
        self::assertSame('ip', $findings[0]->subjectType);
        self::assertSame('6.6.6.6', $findings[0]->subjectValue);
        self::assertSame(5, $findings[0]->eventCount());
        self::assertStringContainsString('5 different accounts', $findings[0]->summary);
    }

    public function testWindowSlides(): void
    {
        // 5 accounts, but spread over 15 minutes: never 5 within 10 minutes.
        $events = [];
        foreach (['u1', 'u2', 'u3', 'u4', 'u5'] as $i => $u) {
            $events[] = $this->ev(sprintf('2026-12-15 10:%02d:00', $i * 4), $u, '6.6.6.6');
        }
        self::assertSame([], $this->rule('ip', 'distinct_accounts', 5, 600)->evaluate($events, []));
    }

    public function testSameAccountBruteForce(): void
    {
        $events = [];
        for ($i = 0; $i < 7; $i++) {
            $events[] = $this->ev(sprintf('2026-12-15 10:00:%02d', $i * 10), 'Alice', '1.2.3.' . $i);
        }
        $findings = $this->rule('account', 'attempts', 5, 300)->evaluate($events, []);
        self::assertCount(1, $findings, 'one burst gives one finding, not one per attempt');
        self::assertSame('alice', $findings[0]->subjectValue, 'accounts are compared case-insensitively');
        self::assertSame(7, $findings[0]->eventCount(), 'the rest of the burst is included');

        $findings = $this->rule('account', 'distinct_ips', 4, 600)->evaluate($events, []);
        self::assertCount(1, $findings);
    }

    public function testSameExecutionTime(): void
    {
        $rule = $this->rule('ip', 'attempts', 3, 1);
        $sameSecond = [
            $this->ev('2026-12-15 10:00:00', 'a', '9.9.9.9'),
            $this->ev('2026-12-15 10:00:00', 'b', '9.9.9.9'),
            $this->ev('2026-12-15 10:00:00', 'c', '9.9.9.9'),
        ];
        self::assertCount(1, $rule->evaluate($sameSecond, []));

        $spread = [
            $this->ev('2026-12-15 10:00:00', 'a', '9.9.9.9'),
            $this->ev('2026-12-15 10:00:01', 'b', '9.9.9.9'),
            $this->ev('2026-12-15 10:00:02', 'c', '9.9.9.9'),
        ];
        self::assertSame([], $rule->evaluate($spread, []), 'one per second is not "the same time"');
    }

    public function testBurstSplitAcrossTwoRuns(): void
    {
        $rule = $this->rule('ip', 'attempts', 5, 300);
        $old = [];
        for ($i = 0; $i < 3; $i++) {
            $old[] = $this->ev("2026-12-15 10:00:0$i", 'a', '5.5.5.5');
        }
        $new = [];
        for ($i = 0; $i < 2; $i++) {
            $new[] = $this->ev("2026-12-15 10:01:0$i", 'a', '5.5.5.5');
        }
        self::assertSame([], $rule->evaluate($old, []), 'first run: 3 attempts');
        $findings = $rule->evaluate($new, $old);
        self::assertCount(1, $findings, 'second run sees the earlier 3 as context');
        self::assertSame(5, $findings[0]->eventCount());
    }

    public function testContextAloneNeverTriggers(): void
    {
        $context = [];
        for ($i = 0; $i < 6; $i++) {
            $context[] = $this->ev("2026-12-15 10:00:0$i", 'a', '5.5.5.5');
        }
        self::assertSame([], $this->rule('ip', 'attempts', 5, 300)->evaluate([], $context));
    }

    public function testNotReportedAgainInsideTheSameWindow(): void
    {
        $previous = new DateTimeImmutable('2026-12-15 10:00:05');
        $rule = $this->rule('ip', 'attempts', 3, 300, $previous);
        $events = [
            $this->ev('2026-12-15 10:01:00', 'a', '5.5.5.5'),
            $this->ev('2026-12-15 10:01:01', 'a', '5.5.5.5'),
            $this->ev('2026-12-15 10:01:02', 'a', '5.5.5.5'),
        ];
        self::assertSame([], $rule->evaluate($events, []));

        $later = [
            $this->ev('2026-12-15 10:20:00', 'a', '5.5.5.5'),
            $this->ev('2026-12-15 10:20:01', 'a', '5.5.5.5'),
            $this->ev('2026-12-15 10:20:02', 'a', '5.5.5.5'),
        ];
        self::assertCount(1, $rule->evaluate($later, []), 'a new burst after the window is reported');
    }

    public function testRejectsBadSettings(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->rule('email', 'attempts', 5, 60);
    }
}
