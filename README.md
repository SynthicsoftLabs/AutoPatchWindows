# Exhaustive Windows Hardening Engine

**By Synthicsoft Labs**

A comprehensive, detection-agnostic Windows hardening engine for Windows 11 Home 25H2 (build 26200.8457) and compatible systems. Applies 463+ security hardening actions across 17 domains based on authoritative security frameworks — regardless of threat detection status.

---

## What This Is

This is not a traditional "scan and fix" tool. It is a **hardening engine** that applies every available security mitigation, configuration lockdown, and attack surface reduction simultaneously. Detection is a separate optional module — hardening runs unconditionally on every execution.

## What It Does

- **17 hardening sections** covering every major Windows attack surface
- **463+ individual actions** applied per run
- **Detection-agnostic**: Hardens against threats known and unknown
- **No API keys, no subscriptions, no cloud dependency**
- **System restore point created automatically** before any changes

## Requirements

- Windows 11 Home/Pro (25H2 recommended, build 26200.8457+)
- PowerShell 5.1 or later
- **Run as Administrator**
- 2-3 minutes of runtime
- Optional reboot for full effect

## Quick Start

### Preview Mode (What-If)
```powershell
.\Windows_Exhaustive_Hardening.ps1 -WhatIf
```

### Full Deployment
```powershell
.\Windows_Exhaustive_Hardening.ps1 -RebootAfterCompletion
```

### Skip Specific Sections
```powershell
# Skip privacy/telemetry hardening
.\Windows_Exhaustive_Hardening.ps1 -SkipPrivacyTelemetry

# Skip detection module (hardening only)
.\Windows_Exhaustive_Hardening.ps1 -SkipDetection

# Multiple skips
.\Windows_Exhaustive_Hardening.ps1 -SkipPrivacyTelemetry -SkipCommunicationPeripherals -SkipOfficeProductivity
```

### Skip Restore Point (if you already have one)
```powershell
.\Windows_Exhaustive_Hardening.ps1 -SkipRestorePoint
```

## The 17 Hardening Sections

| Section | Key Actions |
|---------|-------------|
| **A - Authentication & Identity** | Password policy (14 char min, lockout), NTLMv2-only, LSA Protection, Credential Guard, Windows Hello hardening, WDigest disabled, guest disabled, Ctrl+Alt+Del required |
| **B - Network Security** | Firewall default-deny all profiles, 10 inbound block rules, SMBv1 removed, SMB signing+encryption required, LLMNR/NetBIOS/mDNS/WPAD disabled, DNS over HTTPS, RDP fully hardened, TCP/IP stack hardened |
| **C - Storage & Encryption** | BitLocker TPM+PIN+enhanced PIN, AES-256-XTS enforcement, DMA protection under lock, EFS disabled, removable media write/execute blocked, AutoRun completely disabled |
| **D - Process & Memory Protection** | DEP, ASLR, CFG, SEHOP system-wide, HVCI enabled, VBS enabled, vulnerable driver blocklist, Defender sandbox mode, 6 critical binary exploit mitigations, memory dumps disabled |
| **E - Microsoft Defender & ASR** | All real-time protections on, cloud protection High, all 19 ASR rules in Block mode, tamper protection, network protection, controlled folder access, PUA blocking, signature update |
| **F - Application Control** | SmartScreen max enforcement, Smart App Control, macros from internet blocked, Protected View, DDE disabled, OLE blocked, file extensions visible, AppLocker enforcement |
| **G - Logging & Auditing** | PowerShell script/module/transcription logging, command line in process creation events, 60+ audit policies configured, 1GB event log sizes |
| **H - Services & Features** | 56 unnecessary services disabled, 34 telemetry scheduled tasks disabled, PowerShell 2.0 removed, SMB1/Telnet/TFTP/SNMP/IIS fully removed |
| **I - Privacy & Telemetry** | Telemetry minimized (Required only), advertising ID off, activity history off, Copilot/Recall/Cocreator disabled, widgets disabled, location/camera/mic/sensors denied by default |
| **J - USB & Removable Media** | Write + execute access blocked, AutoRun/AutoPlay disabled, removable storage auditing enabled |
| **K - Browser & Web** | IE COM automation blocked, Edge site isolation + TLS 1.2 min + third-party cookies blocked, Windows Script Host disabled, certificate padding check |
| **L - Office & Productivity** | Macros from internet blocked, VBA warnings, Protected View for all attachments, DDE disabled, OLE blocked, RTF auto-open blocked |
| **M - Kernel & Boot** | Secure Boot verified, test signing OFF, debug OFF, NX ON, DEP AlwaysOn, hibernation OFF (removes hiberfil.sys), BCD hardened |
| **N - Privileges & Access Control** | UAC maximum (all 6 settings), guest deny-all rights, anonymous restricted, admin shares disabled, installer detection ON |
| **O - Communication & Peripherals** | Bluetooth advertising disabled, WiFi Sense off, location off, NFC off, camera/mic deny-by-default |
| **P - Windows Update** | Auto updates ON, P2P delivery OFF, no auto-restart with logged-on users, 365-day feature deferral, 30-day quality deferral |
| **Q - Registry & System** | File extensions visible, hidden files shown, thumbnails disabled, Sticky/Filter/Toggle keys disabled, NTP configured, IPv6 transition technologies disabled |

## Sources & Frameworks

This engine synthesizes hardening guidance from:

- **CIS Benchmark** — Microsoft Windows 11 Enterprise v3 (Level 1 & 2)
- **DISA STIG** — Microsoft Windows 11 v2r7 (All WN11- controls)
- **Microsoft Security Baseline** — Windows 11 25H2
- **NSA/CSS** — Windows Secure Configuration Guidance
- **ACSC** — Hardening Microsoft Windows 10/11 Workstations
- **MITRE ATT&CK** — Windows Mitigations

## Parameters

| Parameter | Description |
|-----------|-------------|
| `-WhatIf` | Preview all actions without applying any changes |
| `-RebootAfterCompletion` | Auto-reboot 60 seconds after completion |
| `-SkipRestorePoint` | Skip automatic system restore point creation |
| `-SkipDetection` | Skip the optional threat detection module |
| `-SkipAuthIdentity` | Skip Section A (Authentication & Identity) |
| `-SkipNetwork` | Skip Section B (Network Security) |
| `-SkipStorageEncryption` | Skip Section C (Storage & Encryption) |
| `-SkipProcessMemoryProtection` | Skip Section D (Process & Memory Protection) |
| `-SkipDefenderASR` | Skip Section E (Microsoft Defender & ASR) |
| `-SkipApplicationControl` | Skip Section F (Application Control) |
| `-SkipLoggingAuditing` | Skip Section G (Logging & Auditing) |
| `-SkipServicesFeatures` | Skip Section H (Services & Features) |
| `-SkipPrivacyTelemetry` | Skip Section I (Privacy & Telemetry) |
| `-SkipUSBRemovableMedia` | Skip Section J (USB & Removable Media) |
| `-SkipBrowserWeb` | Skip Section K (Browser & Web) |
| `-SkipOfficeProductivity` | Skip Section L (Office & Productivity) |
| `-SkipKernelBoot` | Skip Section M (Kernel & Boot) |
| `-SkipPrivilegesAccess` | Skip Section N (Privileges & Access Control) |
| `-SkipCommunicationPeripherals` | Skip Section O (Communication & Peripherals) |
| `-SkipWindowsUpdate` | Skip Section P (Windows Update) |
| `-SkipRegistrySystem` | Skip Section Q (Registry & System) |

## Rollback

A system restore point is created automatically before any changes. To restore:

```powershell
# View available restore points
Get-ComputerRestorePoint | Select-Object -Last 5

# Launch System Restore GUI
rstrui.exe
```

## Logs

All actions are logged to:
```
C:\Windows\Logs\Exhaustive_Hardening.log
```

## Safety Notes

- **Detection is optional and non-blocking.** The detection module runs at the end and only reports. It never prevents hardening from executing.
- **Hardening is unconditional.** Every action in every enabled section runs regardless of system state.
- **Blank/empty passwords are preserved.** The password policy changes only affect future password changes. If you have no password set, you can still log in interactively. Account lockout only triggers on failed login attempts.
- **Some services disabled may affect features you use.** Review Section H if you need Xbox, Bluetooth, Biometrics, or other disabled services. You can re-enable any service via `services.msc`.

## Known Minor Limitations

On Windows 11 Home edition, a small number of enterprise-specific settings may fail gracefully (logged as warnings, never blocking):
- Defender exclusion visibility registry key (protected on Home)
- PowerShell execution policy scope restrictions
- Certain audit policy subcategories not applicable to workgroup machines
- PowerShell 2.0 removal (already removed in 25H2)

These do not affect the overall hardening posture.

## License

Created by Synthicsoft Labs. Use at your own risk. Always run `-WhatIf` first in production environments.

---

*Synthicsoft Labs — Comprehensive Windows Security Hardening*
