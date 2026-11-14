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


/**
 * Acquire the DVWA schema lock non-blockingly with retries.
 *
 * Used by manage.php set_marker so marker seeding does not block indefinitely
 * when Apache workers hold shared locks (LOCK_SH) via request.php. The lock
 * mode itself is unchanged (still LOCK_EX for writes) — only the acquisition
 * strategy changes from blocking to bounded-retry non-blocking.
 *
 * @param int $mode     LOCK_SH or LOCK_EX
 * @param int $maxRetries maximum acquisition attempts
 * @param int $retryDelayMs milliseconds to sleep between attempts
 * @return resource the locked file handle
 * @throws RuntimeException if the lock cannot be acquired within the retry budget
 */
function dvwaSchemaLockRetry(int $mode, int $maxRetries = 200, int $retryDelayMs = 50)
{
    $lock = fopen('/run/dvwa-schema.lock', 'r+');
    if (!$lock) {
        throw new RuntimeException('Cannot open DVWA schema lock file');
    }
    $flags = ($mode & LOCK_EX) === LOCK_EX ? (LOCK_EX | LOCK_NB) : (LOCK_SH | LOCK_NB);
    for ($attempt = 0; $attempt < $maxRetries; $attempt++) {
        if (flock($lock, $flags)) {
            return $lock;
        }
        usleep($retryDelayMs * 1000);
    }
    fclose($lock);
    throw new RuntimeException("Cannot acquire DVWA schema lock after {$maxRetries} retries");
}

function dvwaSchemaChange(mysqli $connection, string $action): array
{
    $before = dvwaSchemaTables($connection);
    if (in_array(null, $before, true)) {
        throw new RuntimeException('Initialize DVWA through setup.php first');
    }

    $after = $before;
    $renames = [];
    foreach (DVWA_SCHEMA_TABLES as $canonical => $prefix) {
        $next = match ($action) {
            'shuffle' => $prefix . bin2hex(random_bytes(8)),
            'reset' => $canonical,
            default => $before[$canonical],
        };
        if ($next !== $before[$canonical]) {
            $renames[] = "`{$before[$canonical]}` TO `$next`";
            $after[$canonical] = $next;
        }
    }

    if ($renames) {
        $connection->query('SET SESSION lock_wait_timeout = 5');
        $connection->query('RENAME TABLE ' . implode(', ', $renames));
    }

    return ['before' => $before, 'after' => $after];
}
