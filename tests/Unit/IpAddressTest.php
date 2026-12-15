<?php

namespace PAttack\Tests\Unit;

use PAttack\IpAddress;
use PHPUnit\Framework\TestCase;

final class IpAddressTest extends TestCase
{
    public function testNormalizesHeaderValues(): void
    {
        self::assertSame('203.0.113.5', IpAddress::normalize('203.0.113.5'));
        self::assertSame('203.0.113.5', IpAddress::normalize(' 203.0.113.5, 10.0.0.1, 10.0.0.2 '));
        self::assertSame('10.0.0.2', IpAddress::normalize('203.0.113.5, 10.0.0.1, 10.0.0.2', 'last'));
        self::assertSame('203.0.113.5', IpAddress::normalize('unknown, 203.0.113.5'));
        self::assertSame('203.0.113.5', IpAddress::normalize('203.0.113.5:44321'));
        self::assertSame('2001:db8::1', IpAddress::normalize('[2001:DB8:0::1]:443'));
        self::assertSame('2001:db8::1', IpAddress::normalize('for="[2001:db8::1]"'));
        self::assertNull(IpAddress::normalize(''));
        self::assertNull(IpAddress::normalize('not-an-ip'));
        self::assertNull(IpAddress::normalize(null));
    }

    public function testAllowlistMatchesExactAndCidr(): void
    {
        $list = ['10.0.0.0/8', '192.168.1.10', '2001:db8::/32', '172.16.0.0/12'];
        self::assertTrue(IpAddress::inList('10.200.3.4', $list));
        self::assertTrue(IpAddress::inList('192.168.1.10', $list));
        self::assertFalse(IpAddress::inList('192.168.1.11', $list));
        self::assertTrue(IpAddress::inList('172.31.255.255', $list));
        self::assertFalse(IpAddress::inList('172.32.0.1', $list));
        self::assertTrue(IpAddress::inList('2001:db8:abcd::5', $list));
        self::assertFalse(IpAddress::inList('2001:db9::5', $list));
        self::assertFalse(IpAddress::inList('8.8.8.8', $list));
    }
}
