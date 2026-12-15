<?php

namespace PAttack\Reporter;

/**
 * POSTs {"text": "..."} JSON, which Slack, Teams and Discord-style webhooks accept.
 */
final class WebhookReporter implements ReporterInterface
{
    /** @var string */
    private $url;
    /** @var string */
    private $minSeverity;

    public function __construct(string $url, string $minSeverity)
    {
        $this->url = $url;
        $this->minSeverity = $minSeverity;
    }

    public function report(array $findings, \DateTimeImmutable $now): void
    {
        $findings = Formatter::atLeast($findings, $this->minSeverity);
        if ($findings === [] || $this->url === '') {
            return;
        }
        $text = 'PAttack: ' . count($findings) . " abnormal activities\n";
        foreach ($findings as $f) {
            $text .= '- ' . Formatter::line($f) . "\n";
        }
        $payload = (string) json_encode(['text' => $text, 'content' => $text], JSON_UNESCAPED_UNICODE);
        $context = stream_context_create(['http' => [
            'method'        => 'POST',
            'header'        => "Content-Type: application/json\r\n",
            'content'       => $payload,
            'timeout'       => 10,
            'ignore_errors' => true,
        ]]);
        $result = @file_get_contents($this->url, false, $context);
        if ($result === false) {
            throw new \RuntimeException('Webhook report failed to send.');
        }
    }
}
