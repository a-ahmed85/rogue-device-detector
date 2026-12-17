$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$path = 'data/demo/operator.dpapi'
if (!(Test-Path $path)) {
    New-Item -ItemType Directory -Force data/demo | Out-Null
    $secret = python -c "import secrets; print(secrets.token_hex(24))"
    $secret | ConvertTo-SecureString -AsPlainText -Force | ConvertFrom-SecureString | Set-Content $path
}
$key = Get-Content $path | ConvertTo-SecureString
$env:RDD_TOKEN = [System.Net.NetworkCredential]::new('operator',$key).Password
Write-Host 'Open http://127.0.0.1:8080/'
Write-Host 'Username  operator'
Write-Host "Password  $env:RDD_TOKEN"
$client = [Net.Sockets.TcpClient]::new()
try {
    $client.Connect('127.0.0.1',8080)
} catch [Net.Sockets.SocketException] {
    Write-Host 'Starting dashboard. Keep this window open.'
    if (!(Test-Path 'data/demo/data/rdd.sqlite3')) {
        python -m rdd -c data/demo/config.yaml demo
        if ($LASTEXITCODE) { throw 'Demo setup failed.' }
    }
    python -m rdd -c data/demo/config.yaml dashboard --simulate
    exit $LASTEXITCODE
} finally {
    $client.Dispose()
}
Write-Host 'Port 8080 is already in use. No second server started.'
