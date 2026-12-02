<#
.SYNOPSIS
  Nullroute - enroll a Windows endpoint.
.DESCRIPTION
  Installs Sysmon (or updates its config if already installed) and the Wazuh
  agent pinned to the manager's version, then enrolls it with the enrollment
  password into the "windows" agent group, whose log collection (Sysmon,
  PowerShell) is managed centrally from the SOC server.
.EXAMPLE
  Set-ExecutionPolicy -Scope Process Bypass -Force
  .\enroll-windows.ps1 -Manager 192.168.19.10 -AgentName win10-victim
.EXAMPLE
  # After the SOC server was rebuilt: replace the existing agent
  .\enroll-windows.ps1 -Manager 192.168.19.10 -AgentName win10-victim -Reinstall
.NOTES
  The enrollment password (WAZUH_ENROLLMENT_PASSWORD in the server's .env) is
  prompted for, or can be passed with -EnrollPassword for unattended rollout.
#>
param(
  [Parameter(Mandatory = $true)][string]$Manager,
  [string]$AgentName = $env:COMPUTERNAME,
  [string]$Group     = "windows",
  [string]$Version   = "4.14.11",
  [string]$EnrollPassword,
  [switch]$Reinstall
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

if (-not $EnrollPassword) {
  $sec = Read-Host "Enrollment password (WAZUH_ENROLLMENT_PASSWORD from the server's .env)" -AsSecureString
  $EnrollPassword = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
}
if (-not $EnrollPassword) { Die "An enrollment password is required." }

$WorkDir   = "C:\Tools\Nullroute"
$SysmonDir = Join-Path $WorkDir "Sysmon"
$AgentDir  = "C:\Program Files (x86)\ossec-agent"
$OssecLog  = Join-Path $AgentDir "ossec.log"
$Msi       = Join-Path $WorkDir "wazuh-agent-$Version-1.msi"
New-Item -ItemType Directory -Force $SysmonDir | Out-Null

# ------------------------------------------------------- connectivity ---
Info "Checking connectivity to $Manager"
foreach ($port in 1514, 1515) {
  $reach = Test-NetConnection $Manager -Port $port -WarningAction SilentlyContinue -InformationLevel Quiet
  if (-not $reach) { Die "Cannot reach ${Manager}:$port. Check the network and that Wazuh is running." }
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
Info "Downloading Wazuh agent $Version"
try {
  Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi" -OutFile $Msi -UseBasicParsing
} catch { Die "Wazuh agent $Version not found. Check the -Version parameter." }

if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) {
  if (-not $Reinstall) { Die "Wazuh agent is already installed. Re-run with -Reinstall to replace it (e.g. after a server rebuild)." }
  Info "-Reinstall: removing the existing agent and its old keys"
  Stop-Service WazuhSvc -ErrorAction SilentlyContinue
  $u = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/x `"$Msi`" /qn"
  if ($u.ExitCode -notin 0, 1605, 3010) { Die "Agent uninstall failed with exit code $($u.ExitCode)." }
  if (Test-Path $AgentDir) { Remove-Item $AgentDir -Recurse -Force }
  Ok "Old agent removed"
}

Info "Installing Wazuh agent as '$AgentName' (group: $Group)"
$msiArgs = "/i `"$Msi`" /qn WAZUH_MANAGER=`"$Manager`" WAZUH_AGENT_NAME=`"$AgentName`" " +
           "WAZUH_AGENT_GROUP=`"$Group`" WAZUH_REGISTRATION_PASSWORD=`"$EnrollPassword`""
$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList $msiArgs
if ($p.ExitCode -notin 0, 3010) { Die "Agent installer failed with exit code $($p.ExitCode)." }
Ok "Wazuh agent installed"

# --------------------------------------------------------------- start ---
Info "Starting the agent"
Restart-Service WazuhSvc
$connected = $false
for ($i = 0; $i -lt 12; $i++) {
  Start-Sleep 5
  if (Select-String -Path $OssecLog -Pattern "Invalid password" -Quiet) {
    Die "The manager rejected the enrollment password. Check WAZUH_ENROLLMENT_PASSWORD in the server's .env."
  }
  if (Select-String -Path $OssecLog -Pattern "Connected to the server" -Quiet) { $connected = $true; break }
}
if (-not $connected) { Die "Agent did not connect within 60s. Check: Get-Content '$OssecLog' -Tail 20" }
Ok "Agent connected to $Manager"

# The group config (which logs to collect) arrives from the manager after the
# first connection. Wait for it, then restart once so the agent applies it.
Info "Waiting for the '$Group' group config from the manager"
$shared = Join-Path $AgentDir "shared\agent.conf"
$received = $false
for ($i = 0; $i -lt 24; $i++) {
  if ((Test-Path $shared) -and (Select-String -Path $shared -Pattern "Nullroute" -Quiet)) { $received = $true; break }
  Start-Sleep 5
}
if (-not $received) { Die "Group config not received within 2 minutes. Check that the '$Group' group exists on the server." }
Restart-Service WazuhSvc
$reading = $false
for ($i = 0; $i -lt 12; $i++) {
  Start-Sleep 5
  if (Select-String -Path $OssecLog -Pattern "Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'" -Quiet) { $reading = $true; break }
}
if (-not $reading) { Die "Agent restarted but is not reading Sysmon events. Check: Get-Content '$OssecLog' -Tail 20" }
Ok "Agent '$AgentName' enrolled in group '$Group' and collecting Sysmon + PowerShell logs. It should now show as Active in the dashboard."
