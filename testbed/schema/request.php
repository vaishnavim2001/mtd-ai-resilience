<?php

require_once __DIR__ . '/schema.php';
require_once '/var/www/html/config/config.inc.php';

require_once __DIR__ . '/defense.php';
dvwaDefenseRequest();

// Keep the lock open for the request, including its database writes.
$dvwaIsSetup = ($_SERVER['SCRIPT_FILENAME'] ?? '') === '/var/www/html/setup.php';
$dvwaSchemaRequestLock = dvwaSchemaLock($dvwaIsSetup ? LOCK_EX : LOCK_SH);

if (!$dvwaIsSetup) {
    $dvwaSchemaConnection = dvwaSchemaConnect();
    $GLOBALS['dvwaSchemaNames'] = dvwaSchemaTables($dvwaSchemaConnection);
    $dvwaSchemaConnection->close();

    // Preserve the original missing-table behavior before initial setup.
    foreach (DVWA_SCHEMA_TABLES as $dvwaCanonical => $dvwaPrefix) {
        $GLOBALS['dvwaSchemaNames'][$dvwaCanonical] ??= $dvwaCanonical;
    }
    $GLOBALS['dvwaSchemaNames']['sqli_users'] = getenv('SQLI_DB') === 'sqlite'
        ? 'users' : $GLOBALS['dvwaSchemaNames']['users'];
}
