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
    $mapping = dvwaSchemaChange($connection, $action);
    $before = $mapping['before'];
    $after = $mapping['after'];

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
