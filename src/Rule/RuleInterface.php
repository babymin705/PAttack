<?php

namespace PAttack\Rule;

use PAttack\Event;
use PAttack\Finding;

interface RuleInterface
{
    public function name(): string;

    /**
     * How many seconds of earlier, already-scanned events this rule needs to
     * see alongside the new ones (0 = none).
     */
    public function lookbackSeconds(): int;

    /**
     * @param Event[] $newEvents     events read in this run, oldest first
     * @param Event[] $contextEvents earlier events within lookbackSeconds(), oldest first
     * @return Finding[]
     */
    public function evaluate(array $newEvents, array $contextEvents): array;
}
