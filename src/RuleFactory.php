<?php

namespace PAttack;

use PAttack\Rule\FailedLoginRule;
use PAttack\Rule\NightActivityRule;
use PAttack\Rule\RuleInterface;
use PDO;

/**
 * Builds the enabled rules from the config.
 */
final class RuleFactory
{
    /**
     * @return RuleInterface[]
     */
    public static function fromConfig(Config $config, PDO $pdo, FindingStore $findings): array
    {
        $rules = [];

        $night = (array) $config->get('rules.night_activity', []);
        if (!empty($night['enabled'])) {
            $rules[] = new NightActivityRule(
                (array) ($night['groups'] ?? []),
                (string) ($night['start'] ?? '22:00'),
                (string) ($night['end'] ?? '06:00'),
                (array) ($night['weekdays'] ?? []),
                new GroupResolver($pdo, $night['group_lookup_sql'] ?? null),
                self::action($night['action'] ?? 'report'),
                (int) ($night['block_minutes'] ?? 0),
                (string) ($night['severity'] ?? 'medium')
            );
        }

        $previous = static function (string $rule, string $type, string $value) use ($findings) {
            return $findings->lastSeen($rule, $type, $value);
        };
        foreach ((array) $config->get('rules.failed_login', []) as $name => $r) {
            if (!is_array($r) || empty($r['enabled'])) {
                continue;
            }
            $rules[] = new FailedLoginRule(
                (string) $name,
                (string) ($r['key'] ?? 'ip'),
                (string) ($r['count'] ?? 'attempts'),
                (int) ($r['threshold'] ?? 5),
                (int) ($r['window_seconds'] ?? 300),
                self::action($r['action'] ?? 'report'),
                (int) ($r['block_minutes'] ?? 0),
                (string) ($r['severity'] ?? 'high'),
                $previous
            );
        }
        return $rules;
    }

    /** @param mixed $action */
    private static function action($action): string
    {
        $action = strtolower((string) $action);
        if (!in_array($action, [Finding::ACTION_REPORT, Finding::ACTION_BLOCK], true)) {
            throw new \InvalidArgumentException("Rule action must be 'report' or 'block', got '$action'");
        }
        return $action;
    }
}
