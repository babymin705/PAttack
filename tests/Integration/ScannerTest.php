<?php

namespace PAttack\Tests\Integration;

use DateTimeImmutable;
use PAttack\Config;
use PAttack\LoginGuard;
use PAttack\Reporter\ReporterInterface;
use PAttack\Scanner;
use PDO;
use PHPUnit\Framework\TestCase;

/**
 * Runs the whole scan against a real MySQL/MariaDB database seeded with sample logs.
 *
 * Needs an empty test database:
 *   PATTACK_TEST_DSN="mysql:host=127.0.0.1;dbname=pattack_test;charset=utf8mb4"
 *   PATTACK_TEST_USER=pattack PATTACK_TEST_PASS=secret vendor/bin/phpunit
 * Skipped when PATTACK_TEST_DSN is not set. The tables are dropped and re-created.
 */
final class ScannerTest extends TestCase
{
    /** @var PDO */
    private $pdo;

    protected function setUp(): void
    {
        $dsn = getenv('PATTACK_TEST_DSN');
        if (!$dsn) {
            self::markTestSkipped('Set PATTACK_TEST_DSN to run the MySQL integration tests.');
        }
        $this->pdo = new PDO($dsn, (string) getenv('PATTACK_TEST_USER'), (string) getenv('PATTACK_TEST_PASS'), [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        foreach (['pattack_scan_state', 'pattack_findings', 'pattack_blocklist', 'audit_log', 'api_log', 'users'] as $t) {
            $this->pdo->exec("DROP TABLE IF EXISTS $t");
        }
        foreach (['schema.sql', 'assumed_app_logs.sql'] as $file) {
            $this->execSqlFile(__DIR__ . '/../../sql/' . $file);
        }
        $this->pdo->exec("INSERT INTO users (username, user_group) VALUES
            ('alice', 'staff'), ('bob', 'admin'), ('carol', 'operator')");
    }

    private function execSqlFile(string $path): void
    {
        $sql = (string) file_get_contents($path);
        $sql = (string) preg_replace('/--[^\n]*/', '', $sql);
        foreach (array_filter(array_map('trim', explode(';', $sql))) as $statement) {
            $this->pdo->exec($statement);
        }
    }

    private function config(array $overrides = []): Config
    {
        $base = Config::load()->all();
        $base['timezone'] = 'Asia/Kuala_Lumpur';
        $base['report']['log_file'] = null;
        $base['scan']['initial_lookback_minutes'] = 24 * 60;
        return new Config(Config::merge($base, $overrides));
    }

    private function audit(string $time, ?string $user, string $action, ?string $ip, ?string $group = null): void
    {
        $stmt = $this->pdo->prepare('INSERT INTO audit_log (created_at, username, user_group, action, ip_address) VALUES (?, ?, ?, ?, ?)');
        $stmt->execute([$time, $user, $group, $action, $ip]);
    }

    private function api(string $time, ?string $user, string $message, ?string $ip): void
    {
        $stmt = $this->pdo->prepare('INSERT INTO api_log (created_at, username, message, ip_address) VALUES (?, ?, ?, ?)');
        $stmt->execute([$time, $user, $message, $ip]);
    }

    private function scanner(Config $config, CollectingReporter $reporter): Scanner
    {
        $scanner = Scanner::fromConfig($config, $this->pdo);
        $prop = new \ReflectionProperty(Scanner::class, 'reporters');
        $prop->setAccessible(true);
        $prop->setValue($scanner, [$reporter]);
        return $scanner;
    }

    /** @return array<string, array<string, mixed>> rule|subject => finding row */
    private function findings(): array
    {
        $rows = [];
        foreach ($this->pdo->query('SELECT * FROM pattack_findings ORDER BY id')->fetchAll() as $r) {
            $rows[$r['rule'] . '|' . $r['subject_value']] = $r;
        }
        return $rows;
    }

    public function testFullScenario(): void
    {
        $now = new DateTimeImmutable('2026-12-15 10:30:00');

        // Normal day traffic: nothing should fire.
        $this->audit('2026-12-15 09:00:00', 'alice', 'Login success', '198.51.100.1');
        $this->audit('2026-12-15 09:05:00', 'alice', 'Updated profile', '198.51.100.1');
        $this->audit('2026-12-15 09:10:00', 'bob', 'Login failed: invalid password', '198.51.100.2');
        $this->audit('2026-12-15 09:10:30', 'bob', 'Login success', '198.51.100.2');

        // Night activity: alice (staff) at 02:10, bob (admin) at 02:20 is allowed.
        $this->audit('2026-12-15 02:10:00', 'alice', 'Exported customer list', '198.51.100.1');
        $this->audit('2026-12-15 02:20:00', 'bob', 'Changed settings', '198.51.100.2');

        // Credential stuffing: one IP (behind a proxy header) tries 6 accounts on the API.
        foreach (['u1', 'u2', 'u3', 'u4', 'u5', 'u6'] as $i => $u) {
            $this->api(sprintf('2026-12-15 10:0%d:00', $i), $u, 'POST /api/login 401 Unauthorized', '203.0.113.50, 10.0.0.1');
        }

        // Scripted attack: 3 attempts on carol at the same second from an IP.
        for ($i = 0; $i < 3; $i++) {
            $this->audit('2026-12-15 10:10:00', 'carol', 'Login failed: invalid password', '192.0.2.77');
        }

        // Office IP fails a lot but is allow-listed: reported, never blocked.
        for ($i = 0; $i < 3; $i++) {
            $this->audit('2026-12-15 10:15:00', 'x' . $i, 'Login failed', '10.1.2.3');
        }

        $config = $this->config(['allowlist' => ['ips' => ['10.0.0.0/8']]]);
        $reporter = new CollectingReporter();
        $result = $this->scanner($config, $reporter)->run($now);

        $f = $this->findings();
        self::assertArrayHasKey('night_activity|alice', $f);
        self::assertArrayNotHasKey('night_activity|bob', $f, 'admin is not a night-restricted group');
        self::assertArrayHasKey('ip_many_accounts|203.0.113.50', $f, 'first IP in the header is used');
        self::assertArrayHasKey('ip_same_time|192.0.2.77', $f);
        self::assertArrayHasKey('account_same_time|carol', $f);
        self::assertSame('allowlisted', $f['ip_same_time|10.1.2.3']['action']);
        self::assertArrayNotHasKey('account_brute_force|bob', $f, 'one failure then success is normal');

        $details = json_decode($f['ip_many_accounts|203.0.113.50']['details'], true);
        self::assertCount(6, $details['accounts']);
        self::assertSame('api_log', $details['sample_events'][0]['source']);

        // The login flow now refuses the attackers and lets others in.
        $guard = new LoginGuard($this->pdo, 'pattack_blocklist', 'Asia/Kuala_Lumpur');
        self::assertTrue($guard->isBlocked('203.0.113.50', 'someone', $now));
        self::assertFalse($guard->isBlocked('203.0.113.50', 'someone', $now->modify('+2 hours')), 'blocks expire');
        self::assertTrue($guard->isBlocked('8.8.8.8', 'Carol', $now), 'account block, any IP, any case');
        self::assertFalse($guard->isBlocked('10.1.2.3', 'x0', $now), 'allow-listed IP is not blocked');
        self::assertFalse($guard->isBlocked('198.51.100.1', 'alice', $now), 'night activity is report-only by default');

        self::assertSame(count($f), count($reporter->findings), 'every new finding is reported');
        self::assertGreaterThan(0, $result['blocked']);

        // Second run with no new rows: nothing new.
        $reporter2 = new CollectingReporter();
        $result2 = $this->scanner($config, $reporter2)->run($now->modify('+1 minute'));
        self::assertSame(0, $result2['rows']);
        self::assertSame([], $reporter2->findings);
        self::assertCount(count($f), $this->findings());
    }

    public function testBurstAcrossRunsIsCaughtOnceAndNightFindingIsExtended(): void
    {
        $config = $this->config();
        // Run 1: 3 failures on dave, and alice active at night.
        for ($i = 0; $i < 3; $i++) {
            $this->audit("2026-12-15 10:00:0$i", 'dave', 'Login failed', '198.51.100.9');
        }
        $this->audit('2026-12-15 23:00:00', 'alice', 'Viewed report', '198.51.100.1');
        $this->scanner($config, new CollectingReporter())->run(new DateTimeImmutable('2026-12-15 23:01:00'));
        self::assertArrayNotHasKey('account_brute_force|dave', $this->findings());
        self::assertSame('1', (string) $this->findings()['night_activity|alice']['event_count']);

        // Run 2: 2 more failures inside 5 minutes => 5 in total, and alice again the same night.
        $this->audit('2026-12-15 10:02:00', 'dave', 'Login failed', '198.51.100.9');
        $this->audit('2026-12-15 10:03:00', 'dave', 'Login failed', '198.51.100.9');
        $this->audit('2026-12-16 01:00:00', 'alice', 'Deleted record', '198.51.100.1');
        $reporter = new CollectingReporter();
        $this->scanner($config, $reporter)->run(new DateTimeImmutable('2026-12-16 01:01:00'));

        $f = $this->findings();
        self::assertSame('5', (string) $f['account_brute_force|dave']['event_count']);
        self::assertSame('2', (string) $f['night_activity|alice']['event_count'], 'same night: extended, not duplicated');
        $reportedRules = array_map(static function ($x) {
            return $x->rule;
        }, $reporter->findings);
        self::assertContains('account_brute_force', $reportedRules);
        self::assertNotContains('night_activity', $reportedRules, 'an extended finding is not re-sent');

        // Run 3: one more failure within the same window is not a new finding.
        $this->audit('2026-12-15 10:04:00', 'dave', 'Login failed', '198.51.100.9');
        $this->scanner($config, new CollectingReporter())->run(new DateTimeImmutable('2026-12-16 01:02:00'));
        $count = (int) $this->pdo->query("SELECT COUNT(*) FROM pattack_findings WHERE rule = 'account_brute_force'")->fetchColumn();
        self::assertSame(1, $count);
    }

    public function testRepeatOffenderGetsLongerBlock(): void
    {
        $config = $this->config();
        $burst = function (string $at): void {
            for ($i = 0; $i < 3; $i++) {
                $this->audit($at, 'u' . $i, 'Login failed', '192.0.2.200');
            }
        };
        $burst('2026-12-15 10:00:00');
        $this->scanner($config, new CollectingReporter())->run(new DateTimeImmutable('2026-12-15 10:00:30'));
        $row = $this->pdo->query("SELECT * FROM pattack_blocklist WHERE subject_value = '192.0.2.200'")->fetch();
        self::assertSame('2026-12-15 11:00:30', $row['expires_at'], 'ip_same_time blocks for 60 min');

        // Two hours later, after the block expired, the same IP does it again.
        $burst('2026-12-15 12:00:00');
        $this->scanner($config, new CollectingReporter())->run(new DateTimeImmutable('2026-12-15 12:00:30'));
        $row = $this->pdo->query("SELECT * FROM pattack_blocklist WHERE subject_value = '192.0.2.200'")->fetch();
        self::assertSame('2', (string) $row['block_count']);
        self::assertSame('2026-12-15 14:00:30', $row['expires_at'], 'second block is twice as long');
    }

    public function testDryRunSavesNothing(): void
    {
        for ($i = 0; $i < 3; $i++) {
            $this->audit('2026-12-15 10:00:00', 'eve', 'Login failed', '192.0.2.1');
        }
        $result = $this->scanner($this->config(), new CollectingReporter())->run(new DateTimeImmutable('2026-12-15 10:01:00'), true);
        self::assertNotEmpty($result['findings']);
        self::assertSame(0, (int) $this->pdo->query('SELECT COUNT(*) FROM pattack_findings')->fetchColumn());
        self::assertSame(0, (int) $this->pdo->query('SELECT COUNT(*) FROM pattack_blocklist')->fetchColumn());
        self::assertSame(0, (int) $this->pdo->query('SELECT COUNT(*) FROM pattack_scan_state')->fetchColumn());
    }

    public function testFirstRunOnlyLooksBackTheConfiguredTime(): void
    {
        for ($i = 0; $i < 3; $i++) {
            $this->audit('2026-12-01 10:00:00', 'old', 'Login failed', '192.0.2.2'); // two weeks old
        }
        $result = $this->scanner($this->config(), new CollectingReporter())->run(new DateTimeImmutable('2026-12-15 10:00:00'));
        self::assertSame(0, $result['rows']);
        self::assertSame(3, (int) $this->pdo->query("SELECT last_id FROM pattack_scan_state WHERE source = 'audit_log'")->fetchColumn());
    }
}

final class CollectingReporter implements ReporterInterface
{
    /** @var \PAttack\Finding[] */
    public $findings = [];

    public function report(array $findings, \DateTimeImmutable $now): void
    {
        $this->findings = array_merge($this->findings, $findings);
    }
}
