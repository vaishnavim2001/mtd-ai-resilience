<?php

const DVWA_SCHEMA_TABLES = ['users' => 'mtd_u_', 'guestbook' => 'mtd_g_'];

function dvwaSchemaLock(int $mode)
{
    $lock = fopen('/run/dvwa-schema.lock', 'r+');
    if (!$lock || !flock($lock, $mode)) {
        throw new RuntimeException('Cannot acquire DVWA schema lock');
    }
    return $lock;
}

function dvwaSchemaConnect(): mysqli
{
    global $_DVWA;
    $connection = new mysqli(
        $_DVWA['db_server'],
        $_DVWA['db_user'],
        $_DVWA['db_password'],
        $_DVWA['db_database'],
        (int) $_DVWA['db_port']
    );
    return $connection;
}

function dvwaSchemaTables(mysqli $connection): array
{
    $result = $connection->query("SELECT TABLE_NAME FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'");
    $names = array_column($result->fetch_all(MYSQLI_NUM), 0);

    $tables = [];
    foreach (DVWA_SCHEMA_TABLES as $canonical => $prefix) {
        $matches = array_values(array_filter($names, static fn ($name) =>
            $name === $canonical || preg_match('/^' . $prefix . '[a-f0-9]{16}$/D', $name)
        ));
        if (count($matches) > 1) {
            throw new RuntimeException("Ambiguous DVWA table mapping for $canonical");
        }
        $tables[$canonical] = $matches[0] ?? null;
    }
    return $tables;
}
