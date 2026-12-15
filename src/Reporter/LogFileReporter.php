<?php

namespace PAttack\Reporter;

final class LogFileReporter implements ReporterInterface
{
    /** @var string */
    private $path;

    public function __construct(string $path)
    {
        $this->path = $path;
    }

    public function report(array $findings, \DateTimeImmutable $now): void
    {
        if ($findings === []) {
            return;
        }
        $dir = dirname($this->path);
        if (!is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }
        $lines = '';
        foreach ($findings as $f) {
            $lines .= $now->format('Y-m-d H:i:s') . ' ' . Formatter::line($f) . PHP_EOL;
        }
        if (@file_put_contents($this->path, $lines, FILE_APPEND | LOCK_EX) === false) {
            throw new \RuntimeException("Cannot write report log {$this->path}");
        }
    }
}
