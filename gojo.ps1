<#
.SYNOPSIS
    GojoLocal v1.3 - Six Eyes Standalone Workstation Enumeration.
    Pure local privesc checks targeting critical files, services, binaries, paths, and registry keys.
.PARAMETER ExportPath
    Optional path to export findings to a structured JSON file.
.EXAMPLE
    .\gojo_local.ps1 -ExportPath .\local_wins.json
#>
param (
    [string]$ExportPath = ""
)

$OutputEncoding = [System.Text.Encoding]::UTF8
$Host.UI.RawUI.WindowTitle = "GojoLocal - Six Eyes Local Active"

# Initialize findings repository for JSON export
$GojoReport = [ordered]@{
    ScanTime           = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    LocalPrivs         = @()
    LocalServiceVulns  = @()
    RegistryFlaws      = @()
    WritableRegKeys    = @()
    FilesWithCreds     = @()
}

function Write-Section ($Title) { Write-Host "`n[=== $Title ===]" -ForegroundColor Cyan -BackgroundColor DarkBlue }
function Write-Win ($Message) { Write-Host "[!] CRITICAL WIN: $Message" -ForegroundColor Red -BackgroundColor Black }
function Write-Info ($Message) { Write-Host "[*] $Message" -ForegroundColor Yellow }
function Write-Good ($Message) { Write-Host "[+] $Message" -ForegroundColor Green }

Clear-Host
Write-Host "====================================================================" -ForegroundColor Magenta
Write-Host "                            GOJOLOCAL v1.3                          " -ForegroundColor Magenta
Write-Host "     [ Service Flaws + AlwaysInstall + Binaries + Creds + Reg Keys ] " -ForegroundColor Magenta
Write-Host "====================================================================" -ForegroundColor Magenta

# ====================================================================
# [ VISUAL PRE-FLIGHT CHECKLIST ]
# ====================================================================
Write-Section "PRE-FLIGHT CHECKLISTS SUMMARY"
Write-Good "[X] Service Misconfigurations Engine Loaded"
Write-Good "[X] AlwaysInstallElevated Engine Loaded"
Write-Good "[X] Modifiable Services Engine Loaded"
Write-Good "[X] Modifiable Service Binaries Engine Loaded"
Write-Good "[X] Unquoted Service Paths Engine Loaded"
Write-Good "[X] Credential Files Engine Loaded"
Write-Good "[X] Writable Registry Keys Engine Loaded"

# ====================================================================
# [ 1. HIGH-IMPACT USER PRIVILEGES ]
# ====================================================================
Write-Section "Token Privileges Audit"
$Tokens = whoami /priv 2>$null

$PrivList = @("SeTCBPrivilege", "SeImpersonatePrivilege", "SeDebugPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege")
foreach ($Priv in $PrivList) {
    if ($Tokens -match $Priv) {
        Write-Win "High-Impact Privilege Present: $Priv"
        $GojoReport.LocalPrivs += $Priv
    }
}

# ====================================================================
# [ 2. REGISTRY & ALWAYSINSTALLELEVATED AUDITS ]
# ====================================================================
Write-Section "Registry Attack Surface & AlwaysInstallElevated"

# AlwaysInstallElevated Check
$RegPath1 = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
$RegPath2 = "HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer"
if ((Get-ItemProperty $RegPath1 -Name AlwaysInstallElevated -ErrorAction SilentlyContinue).AlwaysInstallElevated -eq 1 -and 
    (Get-ItemProperty $RegPath2 -Name AlwaysInstallElevated -ErrorAction SilentlyContinue).AlwaysInstallElevated -eq 1) {
    Write-Win "AlwaysInstallElevated is ENABLED. Execute a custom .msi payload to get SYSTEM permissions."
    $GojoReport.RegistryFlaws += "AlwaysInstallElevated Enabled"
} else {
    Write-Info "AlwaysInstallElevated is secure or unconfigured."
}

# ====================================================================
# [ 3. WRITABLE SERVICE REGISTRY KEYS AUDIT ]
# ====================================================================
Write-Section "Writable Registry Keys Audit"
Write-Info "Scanning HKLM Services registry hive permissions for modifiable service objects..."

$ServicesHive = "HKLM:\SYSTEM\CurrentControlSet\Services"
if (Test-Path $ServicesHive) {
    $SubKeys = Get-ChildItem -Path $ServicesHive -ErrorAction SilentlyContinue
    foreach ($Key in $SubKeys) {
        try {
            $Acl = Get-Acl $Key.PSPath -ErrorAction SilentlyContinue
            if ($Acl) {
                foreach ($Access in $Acl.Access) {
                    if ($Access.IdentityReference -match "Everyone|Users|Authenticated Users" -and $Access.FileSystemRights -match "Write|SetValue|CreateSubKey|FullControl") {
                        Write-Win "Modifiable Service Key: Service registry key [$($Key.PSChildName)] can be altered by [$($Access.IdentityReference)]"
                        $GojoReport.WritableRegKeys += "Writable Service Key: $($Key.PSChildName)"
                    }
                }
            }
        } catch { continue }
    }
}

# ====================================================================
# [ 4. SERVICES, BINARIES, AND UNQUOTED PATHS AUDIT ]
# ====================================================================
Write-Section "Service & Binary Configurations"

$Services = Get-WmiObject Win32_Service | Select-Object Name, PathName, StartMode, StartName
foreach ($Service in $Services) {
    # Unquoted Service Paths Check
    if ($Service.PathName -and $Service.PathName.Trim().StartsWith('"') -eq $false -and $Service.PathName -like "* *" -and $Service.PathName -notlike "*C:\Windows\*") {
        Write-Win "Unquoted Service Path: Name [$($Service.Name)] -> Path [$($Service.PathName)]"
        $GojoReport.LocalServiceVulns += "Unquoted Service Path: $($Service.Name)"
    }
    
    # Modifiable Service Binaries Check
    if ($Service.PathName -match '^"([^"]+)"' -or $Service.PathName -match '^([^\s]+)') {
        $BinaryPath = $Matches[1]
        if ($BinaryPath -and (Test-Path $BinaryPath -ErrorAction SilentlyContinue)) {
            $Acl = Get-Acl $BinaryPath -ErrorAction SilentlyContinue
            if ($Acl) {
                foreach ($Access in $Acl.Access) {
                    if ($Access.IdentityReference -match "Everyone|Users|Authenticated Users" -and $Access.FileSystemRights -match "Write|Modify|FullControl") {
                        Write-Win "Modifiable Service Binary: Service [$($Service.Name)] -> File [$BinaryPath] modifiable by [$($Access.IdentityReference)]"
                        $GojoReport.LocalServiceVulns += "Modifiable Service Binary: $($Service.Name) ($BinaryPath)"
                    }
                }
            }
        }
    }
}

# ====================================================================
# [ 5. CLEARTEXT CREDENTIAL FILES ]
# ====================================================================
Write-Section "Local Cleartext Credential Files"
Write-Info "Checking rapid storage paths for unattended install files and history..."

$CredFiles = @(
    "C:\Windows\Panther\Unattend.xml",
    "C:\Windows\Panther\Unattended.xml",
    "C:\Windows\Panther\Sysprep\unattend.xml",
    "C:\Windows\System32\Sysprep\unattend.xml"
)

foreach ($File in $CredFiles) {
    if (Test-Path $File -ErrorAction SilentlyContinue) {
        Write-Win "Unattended Setup File Discovered: $File (Check for plain or Base64 admin passwords)"
        $GojoReport.FilesWithCreds += "Unattend File: $File"
    }
}

# Console History Check
$HistoryPath = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
if (Test-Path $HistoryPath -ErrorAction SilentlyContinue) {
    if ((Get-Item $HistoryPath).Length -gt 0) {
        Write-Win "PowerShell History File contains data: $HistoryPath"
        $GojoReport.FilesWithCreds += "PS History: $HistoryPath"
        Get-Content $HistoryPath -Tail 3 | ForEach-Object { Write-Info "  -> Code Line: $_" }
    }
}

# ====================================================================
# [ DATA EXPORT ]
# ====================================================================
if ($ExportPath) {
    Write-Section "Exporting Results"
    try {
        $GojoReport | ConvertTo-Json -Depth 4 | Out-File -FilePath $ExportPath -Encoding utf8 -Force
        Write-Good "Findings saved to JSON target: $ExportPath"
    } catch { 
        Write-Host "[-] Export failed: $_" -ForegroundColor Red 
    }
}

Write-Section "GojoLocal Scan Complete. Nah I win."
