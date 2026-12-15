<?php

namespace PAttack\Reporter;

/**
 * One digest email per run, sent with PHP mail() (the server's sendmail/MTA).
 */
final class EmailReporter implements ReporterInterface
{
    /** @var string[] */
    private $to;
    /** @var string */
    private $from;
    /** @var string */
    private $subject;
    /** @var string */
    private $minSeverity;
    /** @var callable */
    private $mailer;

    /**
     * @param string[] $to
     * @param callable|null $mailer function(string $to, string $subject, string $body, string $headers): bool
     */
    public function __construct(array $to, string $from, string $subject, string $minSeverity, ?callable $mailer = null)
    {
        $this->to = $to;
        $this->from = $from;
        $this->subject = $subject;
        $this->minSeverity = $minSeverity;
        $this->mailer = $mailer ?? 'mail';
    }

    public function report(array $findings, \DateTimeImmutable $now): void
    {
        $findings = Formatter::atLeast($findings, $this->minSeverity);
        if ($findings === [] || $this->to === []) {
            return;
        }
        $body = 'PAttack scan at ' . $now->format('Y-m-d H:i:s T') . "\n\n";
        foreach ($findings as $f) {
            $body .= Formatter::line($f) . "\n";
        }
        $body .= "\nDetails (sample log rows) are in the findings table: SELECT * FROM pattack_findings WHERE id IN ("
            . implode(',', array_map(static function ($f) {
                return (int) $f->id;
            }, $findings)) . ");\n";

        $headers = 'From: ' . $this->sanitizeHeader($this->from) . "\r\n"
            . "Content-Type: text/plain; charset=UTF-8\r\n";
        $subject = $this->sanitizeHeader(sprintf($this->subject, count($findings)));
        $ok = ($this->mailer)(implode(', ', array_map([$this, 'sanitizeHeader'], $this->to)), $subject, $body, $headers);
        if (!$ok) {
            throw new \RuntimeException('mail() refused the report email; check the server mail setup.');
        }
    }

    public function sanitizeHeader(string $value): string
    {
        return trim(str_replace(["\r", "\n"], '', $value));
    }
}
