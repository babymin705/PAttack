<?php

namespace PAttack;

/**
 * Helpers for IPs read from request headers.
 */
final class IpAddress
{
    /**
     * Turn a raw header value into one IP.
     * Handles "client, proxy1, proxy2" (X-Forwarded-For), "for=1.2.3.4" (Forwarded),
     * ports ("1.2.3.4:5678", "[2001:db8::1]:443") and surrounding spaces or quotes.
     *
     * @param string $take first | last when the header holds a list
     */
    public static function normalize(?string $raw, string $take = 'first'): ?string
    {
        if ($raw === null) {
            return null;
        }
        $parts = preg_split('/\s*[,;]\s*/', trim($raw)) ?: [];
        if ($take === 'last') {
            $parts = array_reverse($parts);
        }
        foreach ($parts as $part) {
            $ip = self::clean($part);
            if ($ip !== null) {
                return $ip;
            }
        }
        return null;
    }

    private static function clean(string $part): ?string
    {
        $part = trim($part, " \t\"'");
        if (stripos($part, 'for=') === 0) {
            $part = trim(substr($part, 4), " \t\"'");
        }
        if ($part === '') {
            return null;
        }
        // [IPv6]:port or [IPv6]
        if (preg_match('/^\[([0-9a-f:.]+)\](?::\d+)?$/i', $part, $m)) {
            $part = $m[1];
        } elseif (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $part, $m)) {
            // IPv4:port
            $part = $m[1];
        }
        if (filter_var($part, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        // Store IPv6 in one canonical form so the same address always matches.
        $packed = inet_pton($part);
        return $packed === false ? null : (string) inet_ntop($packed);
    }

    /**
     * True if $ip equals an entry or falls inside a CIDR range in $list.
     *
     * @param string[] $list e.g. ['10.0.0.0/8', '203.0.113.7', '2001:db8::/32']
     */
    public static function inList(string $ip, array $list): bool
    {
        $ipBin = @inet_pton($ip);
        if ($ipBin === false) {
            return false;
        }
        foreach ($list as $entry) {
            $entry = trim((string) $entry);
            if ($entry === '') {
                continue;
            }
            $bits = null;
            if (strpos($entry, '/') !== false) {
                [$entry, $bitsStr] = explode('/', $entry, 2);
                $bits = (int) $bitsStr;
            }
            $netBin = @inet_pton($entry);
            if ($netBin === false || strlen($netBin) !== strlen($ipBin)) {
                continue;
            }
            $maxBits = strlen($ipBin) * 8;
            if ($bits === null || $bits >= $maxBits) {
                if ($netBin === $ipBin) {
                    return true;
                }
                continue;
            }
            if ($bits < 0) {
                continue;
            }
            $bytes = intdiv($bits, 8);
            $rem = $bits % 8;
            if (substr($ipBin, 0, $bytes) !== substr($netBin, 0, $bytes)) {
                continue;
            }
            if ($rem === 0) {
                return true;
            }
            $mask = (0xFF << (8 - $rem)) & 0xFF;
            if ((ord($ipBin[$bytes]) & $mask) === (ord($netBin[$bytes]) & $mask)) {
                return true;
            }
        }
        return false;
    }
}
