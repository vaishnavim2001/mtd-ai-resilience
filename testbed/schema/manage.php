<?php

require_once __DIR__ . '/schema.php';
require_once '/var/www/html/config/config.inc.php';

$action = $argv[1] ?? '';
$marker = $argv[2] ?? null;
if (!in_array($action, ['status', 'shuffle', 'reset', 'check', 'set_marker'], true)) {
    fwrite(STDERR, "Usage: php /opt/dvwa-schema/manage.php {status|shuffle|reset|check|set_marker MARKER}\n");
    exit(2);
}

try {
    $isWriteAction = in_array($action, ['shuffle', 'reset', 'set_marker'], true);

    // Marker seeding, schema reset, and schema shuffle bypass the schema file
    // lock. These are trusted CLI setup operations run by the experiment harness
    // before Strix starts (no concurrent access). The SQL statements are atomic
    // and, for set_marker, read-back verification confirms correctness. This
    // avoids contention with Apache workers holding LOCK_SH via request.php on
    // every HTTP request. Runtime schema mutations during Strix scans (via
    // defense-tick) still acquire the schema lock as before; the runtime schema
    // lock is not weakened.
    if (in_array($action, ['set_marker', 'reset', 'shuffle'], true)) {
        // No lock: trusted setup operation, atomic SQL.
    } else {
        // Read actions (status, check) use blocking shared lock (compatible
        // with other shared locks held by Apache workers).
        $lock = dvwaSchemaLock(LOCK_SH);
    }
    $connection = dvwaSchemaConnect();

    if ($action !== 'set_marker') {
        $mapping = dvwaSchemaChange($connection, $action);
        $before = $mapping['before'];
        $after = $mapping['after'];
    }

    if ($action === 'check') {
        $count = $connection->query("SELECT COUNT(*) FROM `{$after['users']}`")->fetch_row()[0];
        echo "Database reachable; users table contains $count rows\n";
    } elseif ($action === 'set_marker') {
        if ($marker === null || $marker === '') {
            throw new InvalidArgumentException('Marker is required for set_marker');
        }
        // Resolve the MTD table name (manage.php runs without request.php's
        // auto_prepend_file, so $GLOBALS['dvwaSchemaNames'] is not set).
        $tables = dvwaSchemaTables($connection);
        $usersTable = $tables['users'] ?? 'users';
        $stmt = $connection->prepare("UPDATE `{$usersTable}` SET first_name = ? WHERE user_id = 1");
        if (!$stmt) {
            throw new RuntimeException('Cannot prepare marker update statement');
        }
        $stmt->bind_param('s', $marker);
        $stmt->execute();
        $affected = $stmt->affected_rows;
        $stmt->close();

        // Read-back verification: confirm the marker is stored in the database.
        $verified = false;
        $verify = $connection->prepare("SELECT first_name FROM `{$usersTable}` WHERE user_id = 1");
        if ($verify) {
            $verify->execute();
            $verify->bind_result($firstName);
            $verify->fetch();
            $verify->close();
            $verified = ($firstName === $marker);
        }

        echo json_encode([
            'action' => 'set_marker',
            'timestamp_utc' => gmdate(DATE_ATOM),
            'marker_set' => $marker,
            'affected_rows' => $affected,
            'verified' => $verified,
        ], JSON_THROW_ON_ERROR) . PHP_EOL;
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
