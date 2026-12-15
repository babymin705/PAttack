<?php

namespace PAttack;

use PDO;

final class Database
{
    public static function connect(Config $config): PDO
    {
        $pdo = new PDO(
            (string) $config->get('database.dsn'),
            (string) $config->get('database.username'),
            (string) $config->get('database.password'),
            [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
            ]
        );
        return $pdo;
    }

    /**
     * Quote a table or column name from the config. Only letters, digits,
     * underscore and one dot (schema.table) are accepted.
     */
    public static function ident(string $name): string
    {
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$/', $name)) {
            throw new \InvalidArgumentException("Invalid table or column name in config: '$name'");
        }
        return implode('.', array_map(static function (string $p): string {
            return '`' . $p . '`';
        }, explode('.', $name)));
    }
}
