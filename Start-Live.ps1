# Run the dashboard and the authorized passive collector in separate terminals.
param(
  [Parameter(Mandatory)][ValidateSet('Dashboard','Monitor','Login')][string]$Role,
  [Parameter(Mandatory)][string]$Adapter
)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$nic = @(Get-NetAdapter | Where-Object { $_.Name -eq $Adapter -and $_.Status -eq 'Up' })
if ($nic.Count -ne 1) { throw 'Specify one connected adapter by its exact Windows name.' }
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $nic[0].ifIndex |
    Where-Object { $_.AddressState -eq 'Preferred' })
if ($addresses.Count -ne 1) { throw 'Expected one IPv4 subnet. For multiple addresses use an explicit CLI configuration.' }
$addr = $addresses[0]
$cidr = "$($addr.IPAddress)/$($addr.PrefixLength)"
$subnet = python -c "import sys,ipaddress; print(ipaddress.ip_interface(sys.argv[1]).network)" $cidr
if ($LASTEXITCODE) { throw 'Cannot determine IPv4 network.' }
$folder = "data/live/$([guid]$nic[0].InterfaceGuid)/$($subnet.Replace('/','-'))"
New-Item -ItemType Directory -Force $folder | Out-Null
$config = "$folder/config.yaml"
if (!(Test-Path -LiteralPath $config)) {
    "network:`n  subnet: $subnet`ndetection:`n  approved_dhcp_servers: []`n  approved_dns_servers: []`n  gateway_ip: null" |
        Set-Content -Encoding ascii -LiteralPath $config
}
Write-Host "Adapter $Adapter   Network $subnet   Config $config"
if ($Role -eq 'Monitor') {
    Remove-Item Env:RDD_TOKEN -ErrorAction SilentlyContinue
    python -m rdd -c $config monitor --iface $nic[0].Name
    exit $LASTEXITCODE
}
$path = "$folder/operator.dpapi"
if (!(Test-Path -LiteralPath $path)) {
    $secret = python -c "import secrets; print(secrets.token_hex(24))"
    $secret | ConvertTo-SecureString -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -LiteralPath $path
}
$key = Get-Content -LiteralPath $path | ConvertTo-SecureString
$env:RDD_TOKEN = [System.Net.NetworkCredential]::new('operator',$key).Password
Write-Host "http://127.0.0.1:8081/   Username operator   Password $env:RDD_TOKEN"
if ($Role -eq 'Login') { return }
python -m rdd -c $config dashboard --port 8081
exit $LASTEXITCODE
