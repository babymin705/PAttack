<?php

namespace PAttack;

/**
 * Loads config/config.php over the defaults in config/config.example.php.
 */
final class Config
{
    /** @var array<string, mixed> */
    private $data;

    /** @param array<string, mixed> $data */
    public function __construct(array $data)
    {
        $this->data = $data;
    }

    public static function load(?string $path = null): self
    {
        $defaults = require __DIR__ . '/../config/config.example.php';
        if ($path === null) {
            return new self($defaults);
        }
        if (!is_file($path)) {
            throw new \RuntimeException("Config file not found: $path (copy config/config.example.php to config/config.php)");
        }
        $overrides = require $path;
        if (!is_array($overrides)) {
            throw new \RuntimeException("Config file must return an array: $path");
        }
        return new self(self::merge($defaults, $overrides));
    }

    /**
     * Recursive merge where keyed arrays merge and lists (e.g. groups, emails) are replaced.
     *
     * @param array<mixed> $base
     * @param array<mixed> $over
     * @return array<mixed>
     */
    public static function merge(array $base, array $over): array
    {
        foreach ($over as $key => $value) {
            if (
                is_array($value) && isset($base[$key]) && is_array($base[$key])
                && !self::isList($value) && !self::isList($base[$key])
            ) {
                $base[$key] = self::merge($base[$key], $value);
            } else {
                $base[$key] = $value;
            }
        }
        return $base;
    }

    /** @param array<mixed> $a */
    private static function isList(array $a): bool
    {
        return $a === [] || array_keys($a) === range(0, count($a) - 1);
    }

    /**
     * Read a value by dotted path, e.g. get('rules.night_activity.groups').
     *
     * @param mixed $default
     * @return mixed
     */
    public function get(string $path, $default = null)
    {
        $node = $this->data;
        foreach (explode('.', $path) as $part) {
            if (!is_array($node) || !array_key_exists($part, $node)) {
                return $default;
            }
            $node = $node[$part];
        }
        return $node;
    }

    /** @return array<string, mixed> */
    public function all(): array
    {
        return $this->data;
    }
}
