<?php

require_once '/var/www/html/config/config.inc.php';
require_once __DIR__ . '/defense.php';

try {
    $action = $argv[1] ?? 'status';
    if ($action === 'events') {
        $path = DVWA_DEFENSE_DIR . '/events.jsonl';
        if (file_exists($path)) {
            readfile($path);
        }
        exit;
    }
    if (!in_array($action, ['status', 'configure', 'tick'], true)) {
        throw new InvalidArgumentException('Use status, configure MODE [INTERVAL COOLDOWN], tick, or events');
    }
    $options = [];
    if ($action === 'configure') {
        $mode = $argv[2] ?? '';
        if (!in_array($mode, DVWA_DEFENSE_MODES, true)) {
            throw new InvalidArgumentException('Modes: ' . implode(', ', DVWA_DEFENSE_MODES));
        }
        $interval = filter_var($argv[3] ?? 10, FILTER_VALIDATE_FLOAT);
        $cooldown = filter_var($argv[4] ?? 10, FILTER_VALIDATE_FLOAT);
        if ($interval === false || $cooldown === false || $interval <= 0 || $cooldown <= 0) {
            throw new InvalidArgumentException('Interval and cooldown must be positive seconds');
        }
        $options = ['mode' => $mode, 'interval_seconds' => $interval, 'cooldown_seconds' => $cooldown];
    }
    echo json_encode(dvwaDefenseStep($action, $options), JSON_THROW_ON_ERROR) . PHP_EOL;
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(1);
}
