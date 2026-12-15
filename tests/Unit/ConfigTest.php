<?php

namespace PAttack\Tests\Unit;

use PAttack\Config;
use PHPUnit\Framework\TestCase;

final class ConfigTest extends TestCase
{
    public function testMergeKeepsDefaultsAndReplacesLists(): void
    {
        $base = ['a' => ['x' => 1, 'y' => 2], 'groups' => ['staff', 'operator']];
        $over = ['a' => ['y' => 3], 'groups' => ['night_shift']];
        self::assertSame(['a' => ['x' => 1, 'y' => 3], 'groups' => ['night_shift']], Config::merge($base, $over));
    }

    public function testDefaultsLoadAndDottedGet(): void
    {
        $config = Config::load();
        self::assertSame('22:00', $config->get('rules.night_activity.start'));
        self::assertSame(5, $config->get('rules.failed_login.ip_many_accounts.threshold'));
        self::assertSame('fallback', $config->get('no.such.key', 'fallback'));
    }
}
