# GojoLocal — Six Eyes Standalone Workstation Recon Framework
<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/befe9014-e914-420a-b80d-2017fb42acfa" />


A single-file, dependency-free, ultra-fast PowerShell enumeration script optimized for detecting local "quick wins" on standalone Windows workstations. 

This framework is built entirely on native .NET libraries and WMI, mirroring the local workstation methodology mapped out in the HackingHusky OSCPv.2 specification. It runs entirely in memory without spawning monitored third-party binaries, allowing you to instantly isolate high-impact privilege escalation vectors.

---

## Technical Auditing Modules

| Target Module | Assessment Criteria | Reference Exploitation Vector |
| :--- | :--- | :--- |
| **Token Privileges** | Checks for elevated administrative delegation tokens (`SeImpersonatePrivilege`, `SeTCBPrivilege`, `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`). | Token Manipulation (GodPotato, SigmaPotato, Named Pipe Impersonation) |
| **AlwaysInstallElevated** | Verifies configuration parameters inside both HKLM and HKCU registry hives. | MSI Installer Misconfiguration Exploit |
| **AutoLogon Harvesting** | Scrapes the Winlogon registry keys for stored plain-text administrative deployment passwords. | Registry Credentials Leak |
| **Writable Service Keys** | Evaluates write, modify, and creation permission boundaries across subkeys under `HKLM:\SYSTEM\CurrentControlSet\Services`. | Service ImagePath Registry Hijacking |
| **Unquoted Service Paths** | Scans all running and stopped services for executable target paths containing spaces without explicit quotation encapsulations. | Unquoted Service Path Interception |
| **Modifiable Service Binaries** | Inspects DACLs and ACL permissions for non-Windows service binaries outside of `C:\Windows`. | Executable Overwrite / Hijack |
| **System PATH Auditing** | Flat-maps all folders tracked by the environmental PATH variable to find world-writable directory strings. | DLL Hijacking (e.g., NTMARTA.dll) |
| **Credential Storage** | Probes common deployment staging paths for `Unattend.xml` answer keys and extracts recent terminal commands from the PSReadLine history log. | Unattended Install Passwords / Console Leaks |

---

## Operational Advantages

* **Standalone Isolation:** Zero Active Directory or domain controller lookup overhead. Optimized strictly for local workstation assessment.
* **No External Dependencies:** Eliminates reliance on external utilities like `accesschk.exe` or `sc.exe` by parsing access controls using internal PowerShell pipeline wrappers.
* **Triage-Ready Telemetry:** Automatically builds an ordered memory map during runtime, allowing instant exporting to clean JSON trees for report generation.

---

## Usage

Run the script from an standard or elevated PowerShell console session.

### Standard Live Display Run
```powershell
powershell -ep bypass -file gojo_local.ps1
```

### Run with Automated JSON Extraction
```powershell
powershell -ep bypass -file gojo_local.ps1 -ExportPath .\local_wins.json
```

---

## Output Visual System

GojoLocal employs clean, conditional visual indicators to accelerate target triage:

* `[=== SECTION ===]` — Functional boundary identifier.
* `[!] CRITICAL WIN` — A high-priority exploit path (e.g., world-writable binary, vulnerable token, exposed credential).
* `[*] INFO` — Structural data points, internal layouts, or access restrictions.
* `[+] GOOD` — Safe conditions, missing vectors, or secure configurations.

---

## Consolidated Data Schema (JSON)

When invoking the `-ExportPath` directive, output telemetry maps into this predictable layout:

```json
{
  "ScanTime": "2026-06-21 14:07:00",
  "LocalPrivs": [
    "SeImpersonatePrivilege",
    "SeDebugPrivilege"
  ],
  "LocalServiceVulns": [
    "Unquoted Service Path: VulnAppService",
    "Modifiable Service Binary: TargetService (C:\\Program Files\\App\\service.exe)"
  ],
  "RegistryFlaws": [
    "AlwaysInstallElevated Enabled"
  ],
  "WritableRegKeys": [
    "Writable Service Key: VulnerableDriverService"
  ],
  "FilesWithCreds": [
    "PS History: C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt"
  ]
}
```

---
*Nah I win.*
