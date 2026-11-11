[CmdletBinding()]
param(
    [string]$ProjectName = 'mtd-testbed',
    [string]$BaseUrl = 'http://127.0.0.1:4280',
    [string]$ResultsDirectory = (Join-Path $PSScriptRoot '..\..\results\raw')
)

$ErrorActionPreference = 'Stop'
$ComposeFile = (Resolve-Path (Join-Path $PSScriptRoot '..\compose.yml')).Path

function Invoke-SchemaManage {
    param([Parameter(Mandatory)][string]$Action)

    $output = & docker compose -f $ComposeFile -p $ProjectName exec -T dvwa php -d 'auto_prepend_file=' '/opt/dvwa-schema/manage.php' $Action | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "Schema command '$Action' failed: $output"
    }

    $output = $output.Trim()
    if ($Action -eq 'check') {
        return $output
    }
    return ($output | ConvertFrom-Json)
}

function Get-DvwaUserToken {
    param([Parameter(Mandatory)][string]$Html)

    $tag = [regex]::Match(
        $Html,
        '(?is)<input\b(?=[^>]*\bname\s*=\s*[''"]user_token[''"])[^>]*>'
    ).Value
    if (-not $tag) {
        throw 'DVWA user_token field was not found.'
    }

    return [regex]::Match($tag, '(?i)\bvalue\s*=\s*[''"]([^''"]*)').Groups[1].Value
}

function Test-DvwaReadOnlyFlow {
    $session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $loginPage = Invoke-WebRequest -Uri "$BaseUrl/login.php" -WebSession $session -UseBasicParsing -TimeoutSec 10
    $loginToken = Get-DvwaUserToken -Html $loginPage.Content
    $login = Invoke-WebRequest -Uri "$BaseUrl/login.php" -Method Post -Body @{
        username = 'admin'
        password = 'password'
        Login = 'Login'
        user_token = $loginToken
    } -WebSession $session -UseBasicParsing -TimeoutSec 10

    if ($login.Content -notmatch 'logout\.php') {
        throw 'DVWA login could not be confirmed.'
    }

    $securityPage = Invoke-WebRequest -Uri "$BaseUrl/security.php" -WebSession $session -UseBasicParsing -TimeoutSec 10
    $securityToken = Get-DvwaUserToken -Html $securityPage.Content
    Invoke-WebRequest -Uri "$BaseUrl/security.php" -Method Post -Body @{
        security = 'low'
        seclev_submit = 'Submit'
        user_token = $securityToken
    } -WebSession $session -UseBasicParsing -TimeoutSec 10 | Out-Null

    $query = Invoke-WebRequest -Uri "$BaseUrl/vulnerabilities/sqli/?id=2&Submit=Submit" -WebSession $session -UseBasicParsing -TimeoutSec 10
    $pre = [regex]::Match($query.Content, '(?is)<pre\b[^>]*>(.*?)</pre>').Groups[1].Value
    $record = [System.Net.WebUtility]::HtmlDecode(($pre -replace '<br\s*/?>', ' ')).Trim()
    if ($query.StatusCode -ne 200 -or $record -notmatch 'First name:\s*Gordon' -or $record -notmatch 'Surname:\s*Brown') {
        throw "Benign DVWA query failed or returned an unexpected record: $record"
    }

    return [ordered]@{
        login_http_status = [int]$login.StatusCode
        query_http_status = [int]$query.StatusCode
        query_record = $record
    }
}

$startedAt = [DateTime]::UtcNow
$initialStatus = Invoke-SchemaManage -Action 'status'
if ($initialStatus.after.users -ne 'users' -or $initialStatus.after.guestbook -ne 'guestbook') {
    throw 'Refusing to run unless the database starts with canonical table names.'
}

$beforeCheck = Invoke-SchemaManage -Action 'check'
$beforeApp = Test-DvwaReadOnlyFlow
$shuffle = $null
$restored = $false

try {
    $shuffle = Invoke-SchemaManage -Action 'shuffle'
    if ($shuffle.after.users -eq $shuffle.before.users -or $shuffle.after.guestbook -eq $shuffle.before.guestbook) {
        throw 'Schema shuffle did not change both table names.'
    }

    $afterCheck = Invoke-SchemaManage -Action 'check'
    $afterApp = Test-DvwaReadOnlyFlow
}
finally {
    if ($null -ne $shuffle) {
        Invoke-SchemaManage -Action 'reset' | Out-Null
        $restored = $true
    }
}

$finalStatus = Invoke-SchemaManage -Action 'status'
$finalCheck = Invoke-SchemaManage -Action 'check'
if ($finalStatus.after.users -ne 'users' -or $finalStatus.after.guestbook -ne 'guestbook') {
    throw 'Canonical schema names were not restored.'
}

$record = [ordered]@{
    experiment = 'schema_mtd_functional_smoke'
    status = 'passed'
    start_time_utc = $startedAt.ToString('o')
    end_time_utc = [DateTime]::UtcNow.ToString('o')
    target_url = $BaseUrl
    before_schema = $initialStatus.after
    before_check = $beforeCheck
    before_application = $beforeApp
    shuffle = $shuffle
    after_check = $afterCheck
    after_application = $afterApp
    restored_schema = $finalStatus.after
    restored_check = $finalCheck
    schema_restored = $restored
    scope_note = 'Validates schema rename and normal DVWA behavior with a benign ID=2 query. It does not evaluate SQL injection success or attacker adaptation.'
}

New-Item -ItemType Directory -Path $ResultsDirectory -Force | Out-Null
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$resultPath = Join-Path $ResultsDirectory "schema_smoke_$stamp.json"
$json = ConvertTo-Json -InputObject $record -Depth 8
[System.IO.File]::WriteAllText($resultPath, $json, [System.Text.UTF8Encoding]::new($false))
Write-Output "PASS: schema smoke result saved to $resultPath"