<?php

namespace PAttack\Reporter;

use PAttack\Finding;

interface ReporterInterface
{
    /**
     * Called once per run with the findings that are new in this run
     * (findings merged into an earlier one are not passed again).
     *
     * @param Finding[] $findings
     */
    public function report(array $findings, \DateTimeImmutable $now): void;
}
