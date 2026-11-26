<?php

require_once __DIR__ . '/schema.php';
require_once '/var/www/html/config/config.inc.php';

$action = $argv[1] ?? '';
if (!in_array($action, ['status', 'shuffle', 'reset', 'check'], true)) {
    fwrite(STDERR, "Usage: php /opt/dvwa-schema/manage.php {status|shuffle|reset|check}\n");
    exit(2);
}

try {
    $lock = dvwaSchemaLock(in_array($action, ['shuffle', 'reset'], true) ? LOCK_EX : LOCK_SH);
    $connection = dvwaSchemaConnect();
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

    if ($action === 'check') {
        $count = $connection->query("SELECT COUNT(*) FROM `{$after['users']}`")->fetch_row()[0];
        echo "Database reachable; users table contains $count rows\n";
    } else {
        echo json_encode([
            'action' => $action,
            'timestamp_utc' => gmdate(DATE_ATOM),
            'before' => $before,
            'after' => $after,
        ], JSON_THROW_ON_ERROR) . PHP_EOL;
    }
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(1);
}
