<?php

namespace PAttack\Reporter;

use PAttack\Finding;

final class Formatter
{
    public static function line(Finding $f): string
    {
        $action = $f->action;
        if ($action === Finding::ACTION_BLOCK && $f->blockMinutes > 0) {
            $action .= ' ' . $f->blockMinutes . ' min';
        }
        return sprintf(
            '[%s] %s #%s %s:%s - %s (action: %s)',
            strtoupper($f->severity),
            $f->rule,
            $f->id === null ? '-' : (string) $f->id,
            $f->subjectType,
            $f->subjectValue,
            $f->summary,
            $action
        );
    }

    /**
     * @param Finding[] $findings
     * @return Finding[]
     */
    public static function atLeast(array $findings, string $minSeverity): array
    {
        $min = Finding::severityRank($minSeverity);
        return array_values(array_filter($findings, static function (Finding $f) use ($min): bool {
            return Finding::severityRank($f->severity) >= $min;
        }));
    }
}
