#!/usr/bin/env php
<?php
/**
 * Remove a block by hand, or list active blocks.
 *   php bin/unblock.php --list
 *   php bin/unblock.php --ip=203.0.113.5
 *   php bin/unblock.php --account=alice
 */

use PAttack\Config;
use PAttack\Database;
use PAttack\IpAddress;

if (PHP_SAPI !== 'cli') {
    exit(1);
}
require __DIR__ . '/../autoload.php';

$opts = getopt('', ['config:', 'ip:', 'account:', 'list']);
$config = Config::load(isset($opts['config']) ? (string) $opts['config'] : __DIR__ . '/../config/config.php');
date_default_timezone_set((string) $config->get('timezone', 'UTC'));
$pdo = Database::connect($config);
$table = Database::ident((string) $config->get('tables.blocklist'));

if (isset($opts['list'])) {
    $stmt = $pdo->prepare("SELECT subject_type, subject_value, rule, block_count, expires_at, reason FROM $table"
        . ' WHERE expires_at IS NULL OR expires_at > :now ORDER BY updated_at DESC');
    $stmt->execute([':now' => date('Y-m-d H:i:s')]);
    foreach ($stmt->fetchAll() as $row) {
        printf("%-7s %-40s until %-19s x%d  %s\n", $row['subject_type'], $row['subject_value'],
            $row['expires_at'] ?? 'removed by hand', $row['block_count'], $row['reason']);
    }
    exit(0);
}

if (isset($opts['ip'])) {
    $type = 'ip';
    $value = IpAddress::normalize((string) $opts['ip']);
} elseif (isset($opts['account'])) {
    $type = 'account';
    $value = strtolower(trim((string) $opts['account']));
} else {
    fwrite(STDERR, "Give --ip=, --account= or --list\n");
    exit(1);
}
$stmt = $pdo->prepare("DELETE FROM $table WHERE subject_type = :t AND subject_value = :v");
$stmt->execute([':t' => $type, ':v' => $value]);
echo $stmt->rowCount() > 0 ? "Unblocked $type $value\n" : "No block found for $type $value\n";
