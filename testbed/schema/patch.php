<?php

// Resolve identifiers inside DVWA's SQL templates before request input is interpolated.
chdir('/var/www/html');
$files = ['login.php', 'dvwa/includes/dvwaPage.inc.php'];
foreach (['authbypass', 'bac', 'brute', 'captcha', 'csrf', 'sqli', 'sqli_blind', 'xss_s'] as $lab) {
    $files = array_merge($files, glob("vulnerabilities/$lab/*.php"), glob("vulnerabilities/$lab/source/*.php"));
}

$pattern = '/(\b(?:FROM|JOIN|UPDATE|INTO|ALTER TABLE|TRUNCATE)\s+)`?(users|guestbook)`?(?![\w`])/i';
foreach ($files as $file) {
    $original = file_get_contents($file);
    $sqli = preg_match('~^vulnerabilities/sqli(?:_blind)?/(?!test\.php$)~', $file);
    $patched = '';
    foreach (token_get_all($original, TOKEN_PARSE) as $token) {
        if (!is_array($token)) {
            $patched .= $token;
            continue;
        }

        [$type, $content] = $token;
        if (in_array($type, [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true)) {
            $singleQuoted = $type === T_CONSTANT_ENCAPSED_STRING && $content[0] === "'";
            $content = preg_replace_callback($pattern, static function ($match) use ($singleQuoted, $sqli) {
                $key = $sqli ? 'sqli_users' : $match[2];
                $variable = "\$GLOBALS['dvwaSchemaNames']['$key']";
                $replacement = $singleQuoted ? "' . $variable . '" : '{' . $variable . '}';
                return str_replace($match[2], $replacement, $match[0]);
            }, $content);
        }
        $patched .= $content;
    }
    if ($file === 'login.php') {
        // The initialization check must follow the renamed table too.
        $patched = str_replace(
            "table_name='users'",
            "table_name='{\$GLOBALS['dvwaSchemaNames']['users']}'",
            $patched,
            $metadataChecks
        );
        if ($metadataChecks !== 1) {
            throw new RuntimeException('Expected one users-table initialization check in login.php');
        }
    }
    if ($patched !== $original) {
        token_get_all($patched, TOKEN_PARSE);
        file_put_contents($file, $patched);
    }
}
