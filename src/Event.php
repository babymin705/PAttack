<?php

namespace PAttack;

use DateTimeImmutable;

/**
 * One row from a monitored log table, normalised.
 */
final class Event
{
    public const LOGIN_FAILED = 'login_failed';
    public const LOGIN_SUCCESS = 'login_success';
    public const OTHER = 'other';

    /** @var string */
    public $source;
    /** @var int */
    public $id;
    /** @var DateTimeImmutable */
    public $time;
    /** @var string|null */
    public $username;
    /** @var string|null normalised client IP */
    public $ip;
    /** @var string */
    public $message;
    /** @var string|null group taken from the log row, if the log has one */
    public $group;
    /** @var string one of the class constants */
    public $type;

    public function __construct(
        string $source,
        int $id,
        DateTimeImmutable $time,
        ?string $username,
        ?string $ip,
        string $message,
        ?string $group,
        string $type
    ) {
        $this->source = $source;
        $this->id = $id;
        $this->time = $time;
        $this->username = ($username === null || trim($username) === '') ? null : trim($username);
        $this->ip = $ip;
        $this->message = $message;
        $this->group = ($group === null || trim($group) === '') ? null : trim($group);
        $this->type = $type;
    }

    public function key(): string
    {
        return $this->source . '#' . $this->id;
    }

    /** @return array<string, mixed> a short form used in finding details */
    public function toArray(): array
    {
        return [
            'source'   => $this->source,
            'id'       => $this->id,
            'time'     => $this->time->format('Y-m-d H:i:s'),
            'username' => $this->username,
            'ip'       => $this->ip,
            'message'  => mb_substr($this->message, 0, 200),
        ];
    }
}
