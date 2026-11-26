<#
.SYNOPSIS
  Nullroute - enroll a Windows endpoint.
.DESCRIPTION
  Installs Sysmon (or updates its config if already installed) and the Wazuh
  agent pinned to the manager's version, adds the Sysmon event channel to the
  agent config, and connects it to the Nullroute server.
.EXAMPLE
  Set-ExecutionPolicy -Scope Process Bypass -Force
  .\enroll-windows.ps1 -Manager 192.168.19.10 -AgentName win10-victim
#>
param(
  [Parameter(Mandatory = $true)][string]$Manager,
  [string]$AgentName = $env:COMPUTERNAME,
  [string]$Version   = "4.14.11"
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"   # makes Invoke-WebRequest much faster
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Info($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Die($m)  { Write-Host "[x] $m" -ForegroundColor Red; exit 1 }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Die "Run this script from PowerShell opened as Administrator." }

$WorkDir   = "C:\Tools\Nullroute"
$SysmonDir = Join-Path $WorkDir "Sysmon"
$OssecConf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$OssecLog  = "C:\Program Files (x86)\ossec-agent\ossec.log"
New-Item -ItemType Directory -Force $SysmonDir | Out-Null

# ------------------------------------------------------- connectivity ---
Info "Checking connectivity to $Manager"
foreach ($port in 1514, 1515) {
  $ok = Test-NetConnection $Manager -Port $port -WarningAction SilentlyContinue -InformationLevel Quiet
  if (-not $ok) { Die "Cannot reach ${Manager}:$port. Check the VM network and that Wazuh is running." }
}
Ok "Manager reachable on 1514 and 1515"

# -------------------------------------------------------------- sysmon ---
Info "Downloading Sysmon"
Invoke-WebRequest "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$SysmonDir\Sysmon.zip" -UseBasicParsing
Expand-Archive "$SysmonDir\Sysmon.zip" -DestinationPath $SysmonDir -Force

# The SwiftOnSecurity config is the known-good source. sysmon-modular URLs
# are kept as fallbacks in case the primary moves.
$configUrls = @(
  "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml",
  "https://raw.githubusercontent.com/olafhartong/sysmon-modular/main/sysmonconfig.xml",
  "https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml"
)
$cfg = "$SysmonDir\sysmonconfig.xml"
$got = $false
foreach ($u in $configUrls) {
  try { Invoke-WebRequest $u -OutFile $cfg -UseBasicParsing; Ok "Sysmon config from $u"; $got = $true; break }
  catch { Warn "Config not available at $u" }
}
if (-not $got) { Die "Could not download any Sysmon configuration." }

$sysmonExe = Join-Path $SysmonDir "Sysmon64.exe"
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
  Info "Sysmon already installed, updating its configuration"
  & $sysmonExe -c $cfg | Out-Null
} else {
  Info "Installing Sysmon"
  & $sysmonExe -accepteula -i $cfg | Out-Null
}
if ((Get-Service Sysmon64).Status -ne "Running") { Die "Sysmon64 service is not running." }
Ok "Sysmon running"

# --------------------------------------------------------------- agent ---
if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) {
  Warn "Wazuh agent already installed, skipping install"
} else {
  $msi = Join-Path $WorkDir "wazuh-agent-$Version-1.msi"
  Info "Downloading Wazuh agent $Version"
  try {
    Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi" -OutFile $msi -UseBasicParsing
  } catch { Die "Wazuh agent $Version not found. Check the -Version parameter." }
  Info "Installing Wazuh agent as '$AgentName'"
  $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$msi`" /qn WAZUH_MANAGER=`"$Manager`" WAZUH_AGENT_NAME=`"$AgentName`""
  if ($p.ExitCode -notin 0, 3010) { Die "Agent installer failed with exit code $($p.ExitCode)." }
  Ok "Wazuh agent installed"
}

# ------------------------------------------------- sysmon log channel ---
if (-not (Select-String -Path $OssecConf -Pattern "Microsoft-Windows-Sysmon/Operational" -Quiet)) {
  Add-Content -Path $OssecConf -Value @"

<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
"@
  Ok "Agent configured to collect Sysmon events"
}

# --------------------------------------------------------------- start ---
Info "Starting the agent"
Restart-Service WazuhSvc
$connected = $false
for ($i = 0; $i -lt 12; $i++) {
  Start-Sleep 5
  if (Select-String -Path $OssecLog -Pattern "Connected to the server" -Quiet) { $connected = $true; break }
}
if (-not $connected) { Die "Agent did not connect within 60s. Check: Get-Content '$OssecLog' -Tail 20" }
Ok "Agent '$AgentName' connected to $Manager. It should now show as Active in the dashboard."
