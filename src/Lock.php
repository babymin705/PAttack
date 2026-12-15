<?php

namespace PAttack;

/**
 * File lock so two cron runs never scan at the same time.
 */
final class Lock
{
    /** @var resource|null */
    private $handle;

    public function acquire(string $path): bool
    {
        $dir = dirname($path);
        if (!is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }
        $handle = fopen($path, 'c');
        if ($handle === false) {
            throw new \RuntimeException("Cannot open lock file $path");
        }
        if (!flock($handle, LOCK_EX | LOCK_NB)) {
            fclose($handle);
            return false;
        }
        ftruncate($handle, 0);
        fwrite($handle, (string) getmypid());
        $this->handle = $handle;
        return true;
    }

    public function release(): void
    {
        if ($this->handle !== null) {
            flock($this->handle, LOCK_UN);
            fclose($this->handle);
            $this->handle = null;
        }
    }

    public function __destruct()
    {
        $this->release();
    }
}
