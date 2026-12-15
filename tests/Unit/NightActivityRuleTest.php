<?php

namespace PAttack\Tests\Unit;

use PAttack\Event;
use PAttack\Rule\NightActivityRule;
use PHPUnit\Framework\TestCase;

final class NightActivityRuleTest extends TestCase
{
    use EventFactory;

    private function rule(array $weekdays = []): NightActivityRule
    {
        $groups = ['alice' => 'staff', 'bob' => 'admin', 'carol' => 'Operator'];
        return new NightActivityRule(['staff', 'operator'], '22:00', '06:00', $weekdays, static function (string $u) use ($groups) {
            return $groups[$u] ?? null;
        });
    }

    public function testFlagsRestrictedGroupsOnlyAtNight(): void
    {
        $events = [
            $this->ev('2026-12-14 21:59:59', 'alice', '1.1.1.1', Event::OTHER), // day
            $this->ev('2026-12-14 22:00:00', 'alice', '1.1.1.1', Event::OTHER), // night starts
            $this->ev('2026-12-15 02:30:00', 'alice', '1.1.1.1', Event::LOGIN_SUCCESS),
            $this->ev('2026-12-15 06:00:00', 'alice', '1.1.1.1', Event::OTHER), // night over
            $this->ev('2026-12-15 01:00:00', 'bob', '1.1.1.2', Event::OTHER),   // group not restricted
            $this->ev('2026-12-15 03:00:00', 'carol', '1.1.1.3', Event::OTHER), // case-insensitive group
            $this->ev('2026-12-15 03:00:00', null, '1.1.1.4', Event::OTHER),    // no user
            $this->ev('2026-12-15 03:00:00', 'dave', '1.1.1.5', Event::OTHER, 'staff'), // group from the log row
        ];
        $findings = $this->rule()->evaluate($events, []);
        $byUser = [];
        foreach ($findings as $f) {
            $byUser[$f->subjectValue] = $f;
        }
        self::assertSame(['alice', 'carol', 'dave'], array_keys($byUser));
        self::assertSame(2, $byUser['alice']->eventCount(), 'both events belong to the night that started 14 Dec 22:00');
        self::assertSame('2026-12-14 22:00:00', $byUser['alice']->mergeSince->format('Y-m-d H:i:s'));
        self::assertSame('2026-12-14 22:00:00', $byUser['carol']->mergeSince->format('Y-m-d H:i:s'));
    }

    public function testWeekdaysUseTheDayTheNightStarted(): void
    {
        // Mon-Fri nights only. 2026-12-19 is a Saturday.
        $rule = $this->rule([1, 2, 3, 4, 5]);
        self::assertNotNull($rule->nightStart(new \DateTimeImmutable('2026-12-19 02:00:00')), 'Friday night, after midnight');
        self::assertNull($rule->nightStart(new \DateTimeImmutable('2026-12-19 23:00:00')), 'Saturday night');
        self::assertNull($rule->nightStart(new \DateTimeImmutable('2026-12-20 03:00:00')), 'still Saturday night');
    }

    public function testSameDayWindow(): void
    {
        $rule = new NightActivityRule(['staff'], '01:00', '05:00', [], static function () {
            return 'staff';
        });
        self::assertNull($rule->nightStart(new \DateTimeImmutable('2026-12-15 00:59:00')));
        self::assertNotNull($rule->nightStart(new \DateTimeImmutable('2026-12-15 01:00:00')));
        self::assertNull($rule->nightStart(new \DateTimeImmutable('2026-12-15 05:00:00')));
    }
}
