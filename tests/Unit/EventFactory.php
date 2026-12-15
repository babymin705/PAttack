<?php

namespace PAttack\Tests\Unit;

use DateTimeImmutable;
use PAttack\Event;

trait EventFactory
{
    /** @var int */
    private $nextId = 1;

    private function ev(string $time, ?string $user, ?string $ip, string $type = Event::LOGIN_FAILED, ?string $group = null, string $source = 'audit_log'): Event
    {
        return new Event($source, $this->nextId++, new DateTimeImmutable($time), $user, $ip, 'test message', $group, $type);
    }
}
