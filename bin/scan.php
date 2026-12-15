#!/usr/bin/env php
<?php
/**
 * PAttack scan: run from cron, e.g. every minute:
 *   * * * * * php /opt/pattack/bin/scan.php >> /var/log/pattack-cron.log 2>&1
 *
 * Options:
 *   --config=PATH   config file (default: config/config.php)
 *   --dry-run       detect and print findings without saving, blocking or reporting
 *   --quiet         print only findings and errors
 *
 * Exit codes: 0 ok, 1 error, 2 another scan is still running.
 */

use PAttack\Config;
use PAttack\Database;
use PAttack\Lock;
use PAttack\Reporter\Formatter;
use PAttack\Scanner;

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Run from the command line.\n");
}

require __DIR__ . '/../autoload.php';

$opts = getopt('', ['config:', 'dry-run', 'quiet']);
$configPath = isset($opts['config']) ? (string) $opts['config'] : __DIR__ . '/../config/config.php';
$dryRun = isset($opts['dry-run']);
$quiet = isset($opts['quiet']);

try {
    $config = Config::load($configPath);
    date_default_timezone_set((string) $config->get('timezone', 'UTC'));
    $now = new DateTimeImmutable('now');
    $out = static function (string $line) use ($quiet, $now): void {
        if (!$quiet) {
            echo $now->format('Y-m-d H:i:s') . ' ' . $line . PHP_EOL;
        }
    };

    $lock = new Lock();
    if (!$lock->acquire((string) $config->get('scan.lock_file'))) {
        fwrite(STDERR, $now->format('Y-m-d H:i:s') . " another scan is still running, skipping\n");
        exit(2);
    }

    $pdo = Database::connect($config);
    $scanner = Scanner::fromConfig($config, $pdo, $out);
    $result = $scanner->run($now, $dryRun);

    foreach ($result['findings'] as $finding) {
        echo $now->format('Y-m-d H:i:s') . ' ' . Formatter::line($finding) . PHP_EOL;
    }
    $out(sprintf(
        'done: %d rows scanned, %d finding(s), %d block(s)%s',
        $result['rows'],
        count($result['findings']),
        $result['blocked'],
        $dryRun ? ' (dry run)' : ''
    ));
    $lock->release();
    exit(0);
} catch (Throwable $e) {
    fwrite(STDERR, date('Y-m-d H:i:s') . ' ERROR ' . get_class($e) . ': ' . $e->getMessage() . PHP_EOL);
    exit(1);
}
