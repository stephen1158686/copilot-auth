$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Security/Microsoft.PowerShell.Security.psd1')
$runtime = Join-Path $PSScriptRoot '.runtime'
$clientId = (Get-Content -Raw -LiteralPath (Join-Path $runtime 'github-app-client-id.txt')).Trim()
if ($clientId -cnotmatch '^[A-Za-z0-9_-]{1,100}$') {
    throw 'Invalid GitHub App client ID.'
}
Write-Host "GitHub App Client ID: $clientId"
$secret = Read-Host 'Paste the GitHub App client secret and press Enter' -AsSecureString
if ($secret.Length -eq 0) {
    throw 'No client secret entered.'
}
$destination = Join-Path $runtime ($clientId + '.dpapi')
$temporary = $destination + '.' + [guid]::NewGuid().ToString('N')
try {
    [IO.File]::WriteAllText($temporary, (ConvertFrom-SecureString $secret))
    if ([IO.File]::Exists($destination)) {
        [IO.File]::Replace($temporary, $destination, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [IO.File]::Move($temporary, $destination)
    }
} finally {
    $secret.Dispose()
    if ([IO.File]::Exists($temporary)) {
        [IO.File]::Delete($temporary)
    }
}
Write-Host 'Saved. Refresh http://127.0.0.1:4936/ to continue.'
