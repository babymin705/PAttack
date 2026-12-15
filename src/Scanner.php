<?php

namespace PAttack;

use DateTimeImmutable;
use PAttack\Reporter\ReporterInterface;
use PAttack\Rule\RuleInterface;
use PDO;

/**
 * One cron run: read new log rows, run the rules, record findings,
 * block what needs blocking, move the cursors, then send reports.
 */
final class Scanner
{
    /** @var PDO */
    private $pdo;
    /** @var Config */
    private $config;
    /** @var LogSource[] */
    private $sources;
    /** @var RuleInterface[] */
    private $rules;
    /** @var StateStore */
    private $state;
    /** @var FindingStore */
    private $findings;
    /** @var Blocklist */
    private $blocklist;
    /** @var ReporterInterface[] */
    private $reporters;
    /** @var callable(string): void */
    private $log;

    /**
     * @param LogSource[] $sources
     * @param RuleInterface[] $rules
     * @param ReporterInterface[] $reporters
     * @param callable(string): void|null $log progress output
     */
    public function __construct(
        PDO $pdo,
        Config $config,
        array $sources,
        array $rules,
        StateStore $state,
        FindingStore $findings,
        Blocklist $blocklist,
        array $reporters,
        ?callable $log = null
    ) {
        $this->pdo = $pdo;
        $this->config = $config;
        $this->sources = $sources;
        $this->rules = $rules;
        $this->state = $state;
        $this->findings = $findings;
        $this->blocklist = $blocklist;
        $this->reporters = $reporters;
        $this->log = $log ?? static function (string $line): void {
        };
    }

    /**
     * Build a scanner with everything wired from the config.
     */
    public static function fromConfig(Config $config, PDO $pdo, ?callable $log = null): self
    {
        $tz = new \DateTimeZone((string) $config->get('timezone', date_default_timezone_get()));
        $ipTake = (string) $config->get('ip.take', 'first');
        $sources = [];
        foreach ((array) $config->get('sources', []) as $name => $settings) {
            if (is_array($settings) && !empty($settings['enabled'])) {
                $sources[] = new LogSource((string) $name, $pdo, $settings, $ipTake, $tz);
            }
        }
        $findings = new FindingStore($pdo, (string) $config->get('tables.findings'));
        $reporters = [];
        $logFile = $config->get('report.log_file');
        if (is_string($logFile) && $logFile !== '') {
            $reporters[] = new Reporter\LogFileReporter($logFile);
        }
        if ($config->get('report.email.enabled')) {
            $reporters[] = new Reporter\EmailReporter(
                (array) $config->get('report.email.to', []),
                (string) $config->get('report.email.from', ''),
                (string) $config->get('report.email.subject', '[PAttack] %d abnormal activities detected'),
                (string) $config->get('report.email.min_severity', 'medium')
            );
        }
        if ($config->get('report.webhook.enabled')) {
            $reporters[] = new Reporter\WebhookReporter(
                (string) $config->get('report.webhook.url', ''),
                (string) $config->get('report.webhook.min_severity', 'high')
            );
        }
        return new self(
            $pdo,
            $config,
            $sources,
            RuleFactory::fromConfig($config, $pdo, $findings),
            new StateStore($pdo, (string) $config->get('tables.state')),
            $findings,
            new Blocklist(
                $pdo,
                (string) $config->get('tables.blocklist'),
                (float) $config->get('blocking.repeat_multiplier', 1),
                (int) $config->get('blocking.max_block_minutes', 0)
            ),
            $reporters,
            $log
        );
    }

    /**
     * @param bool $dryRun detect and print only: nothing is saved, blocked or reported
     * @return array{rows: int, findings: Finding[], blocked: int}
     */
    public function run(DateTimeImmutable $now, bool $dryRun = false): array
    {
        $batch = max(1, (int) $this->config->get('scan.batch_size', 5000));
        $maxRows = max($batch, (int) $this->config->get('scan.max_rows_per_run', 200000));
        $lookbackMin = (int) $this->config->get('scan.initial_lookback_minutes', 60);

        $lookback = 0;
        foreach ($this->rules as $rule) {
            $lookback = max($lookback, $rule->lookbackSeconds());
        }

        // 1. Read new rows from every source.
        $newEvents = [];
        $context = [];
        $cursors = [];
        foreach ($this->sources as $source) {
            $cursor = $this->state->get($source->name());
            if ($cursor === null) {
                $cursor = $source->initialCursor($now->modify("-$lookbackMin minutes"));
                ($this->log)(sprintf('%s: first run, starting after id %d', $source->name(), $cursor));
            }
            $startCursor = $cursor;
            $read = 0;
            $events = [];
            while ($read < $maxRows) {
                $rows = $source->fetchAfter($cursor, min($batch, $maxRows - $read));
                if ($rows === []) {
                    break;
                }
                foreach ($rows as $e) {
                    $events[] = $e;
                    $cursor = max($cursor, $e->id);
                }
                $read += count($rows);
                if (count($rows) < $batch) {
                    break;
                }
            }
            $cursors[$source->name()] = $cursor;
            ($this->log)(sprintf('%s: %d new rows (ids %d..%d)', $source->name(), $read, $startCursor + 1, $cursor));

            // 2. Earlier rows that windowed rules need to see with the new ones.
            if ($events !== [] && $lookback > 0) {
                $earliest = $events[0]->time;
                foreach ($events as $e) {
                    if ($e->time < $earliest) {
                        $earliest = $e->time;
                    }
                }
                $since = $earliest->modify('-' . $lookback . ' seconds');
                $context = array_merge($context, $source->fetchContext($since, $startCursor, $maxRows));
            }
            $newEvents = array_merge($newEvents, $events);
        }

        $byTime = static function (Event $a, Event $b): int {
            return [$a->time, $a->source, $a->id] <=> [$b->time, $b->source, $b->id];
        };
        usort($newEvents, $byTime);
        usort($context, $byTime);

        // 3. Rules.
        $found = [];
        foreach ($this->rules as $rule) {
            foreach ($rule->evaluate($newEvents, $context) as $finding) {
                $found[] = $finding;
            }
        }

        if ($dryRun) {
            ($this->log)(sprintf('dry run: %d finding(s), nothing saved', count($found)));
            return ['rows' => count($newEvents), 'findings' => $found, 'blocked' => 0];
        }

        // 4. Save findings, block, and move cursors in one transaction, so a
        //    crash never skips rows or reports the same rows twice.
        $blocked = 0;
        $allowIps = (array) $this->config->get('allowlist.ips', []);
        $allowAccounts = array_map('strtolower', (array) $this->config->get('allowlist.accounts', []));
        $this->pdo->beginTransaction();
        try {
            foreach ($found as $finding) {
                $action = $finding->action;
                if ($action === Finding::ACTION_BLOCK && $this->isAllowlisted($finding, $allowIps, $allowAccounts)) {
                    $action = Finding::ACTION_ALLOWLISTED;
                    $finding->action = $action;
                }
                $this->findings->save($finding, $action, $now);
                if ($action === Finding::ACTION_BLOCK && !$finding->merged) {
                    $this->blocklist->block(
                        $finding->subjectType,
                        $finding->subjectValue,
                        $finding->blockMinutes,
                        $finding->summary,
                        $finding->rule,
                        $finding->id,
                        $now
                    );
                    $blocked++;
                }
            }
            foreach ($cursors as $name => $cursor) {
                $this->state->set($name, $cursor, $now);
            }
            $this->blocklist->purgeExpired($now, (int) $this->config->get('blocking.purge_after_days', 30));
            $this->pdo->commit();
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }

        // 5. Reports go out only after the data is safely saved.
        $fresh = array_values(array_filter($found, static function (Finding $f): bool {
            return !$f->merged;
        }));
        foreach ($this->reporters as $reporter) {
            try {
                $reporter->report($fresh, $now);
            } catch (\Throwable $e) {
                ($this->log)('report failed (' . get_class($reporter) . '): ' . $e->getMessage());
            }
        }

        return ['rows' => count($newEvents), 'findings' => $found, 'blocked' => $blocked];
    }

    /**
     * @param string[] $ips
     * @param string[] $accounts
     */
    private function isAllowlisted(Finding $f, array $ips, array $accounts): bool
    {
        if ($f->subjectType === 'ip') {
            return IpAddress::inList($f->subjectValue, $ips);
        }
        return in_array(strtolower($f->subjectValue), $accounts, true);
    }
}
