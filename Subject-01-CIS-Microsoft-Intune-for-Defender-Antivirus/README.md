# Subject-01: CIS Microsoft Intune for Microsoft Defender Antivirus (v1.0.1)

## Part I: Compact Architect X-Ray (Security Design & Trade-Offs)

### 01. `code_01_maps_local_override_lock.py` (CIS 1.3.1 | Notes [1])
Locks LocalSettingOverrideSpynetReporting=0 so local users cannot disable MAPS telemetry; trade-off is no local override testing. Async Q&A: (1) Registry: LocalSettingOverrideSpynetReporting=0. (2) User impact: None.

### 02. `code_02_block_at_first_sight.py` (CIS 1.3.2 | Notes [2])
Keeps DisableBlockAtFirstSeen=0 to block unknown binaries in seconds via MAPS cloud ML; trade-off is brief cloud lookup latency and Defender Plan 1+ requirement. Async Q&A: (1) Prerequisites: MAPS + SubmitSamplesConsent 1 or 3. (2) Registry: DisableBlockAtFirstSeen=0.

### 03. `code_03_realtime_process_scanning.py` (CIS 1.8.1 | Notes [2])
Enforces DisableScanOnRealtimeEnable=0 so process scanning runs whenever real-time protection activates; trade-off is minor startup CPU/I/O spike. Async Q&A: (1) Purpose: Catches malware started during pauses. (2) Registry: DisableScanOnRealtimeEnable=0.

### 04. `code_04_disable_watson_events.py` (CIS 1.10.1 Level-2 | Notes [2, 10])
Sets DisableGenericReports=1 to stop automatic Watson crash dumps leaking sensitive memory data; trade-off is slower vendor diagnostics. Async Q&A: (1) Profile: Level 2 - Workstation. (2) CIS v8 mapping: Unmapped.

### 05. `code_05_auto_routine_remediation.py` (CIS 1.14 | Notes [2])
Locks DisableRoutinelyTakingAction=0 so Defender auto-remediates threats after 5 seconds without user prompts; trade-off is auto-quarantine of unapproved admin tools. Async Q&A: (1) Default delay: ~5s. (2) Registry: DisableRoutinelyTakingAction=0.

### 06. `code_06_archive_and_email_scanning.py` (CIS 2.1 & 2.4 | Notes [3])
Enables AllowArchiveScanning=1 and AllowEmailScanning=1 to inspect .zip/.rar/.7z/.iso and .pst/.dbx/.mbx containers; trade-off is minor latency opening large mail files. Async Q&A: (1) Mail formats: .pst, .dbx, .mbx, mime, binhex. (2) Default email scan: Disabled.

### 07. `code_07_behavior_and_cloud_protection.py` (CIS 2.2 & 2.3 | Notes [3])
Enforces AllowBehaviorMonitoring=1 and AllowCloudProtection=1 for runtime heuristics and MAPS cloud intelligence; trade-off is continuous outbound cloud queries. Async Q&A: (1) ASR dependency: AllowCloudProtection. (2) Tamper Protection: Blocks local overrides.

### 08. `code_08_removable_drive_full_scan.py` (CIS 2.5 | Notes [3, 10])
Sets AllowFullScanRemovableDriveScanning=1 so full scans inspect USB drives; trade-off is longer full-scan durations with large external drives. Async Q&A: (1) Default: Disabled. (2) CIS v8: 10.4.

### 09. `code_09_on_access_and_realtime_core.py` (CIS 2.6 & 2.7 | Notes [3])
Locks AllowOnAccessProtection=1 and AllowRealtimeMonitoring=1 for continuous file and execution monitoring; trade-off is baseline CPU/memory overhead. Async Q&A: (1) Tamper Protection: Ignores local disable attempts. (2) Registry: Both = 1.

### 10. `code_10_ioav_downloads_and_script_scan.py` (CIS 2.8 & 2.9 | Notes [4])
Enforces AllowIOAVProtection=1 and AllowScriptScanning=1 to scan downloads, attachments, and scripts before execution; trade-off is slight download delay. Async Q&A: (1) Download registry: AllowIOAVProtection=1. (2) Pre-execution script scan: Yes.
### 11. `code_11_asr_drivers_lsass_credential_guard.py` (CIS 2.10 & 2.13 | Notes [4, 10])
Blocks vulnerable signed driver drops (56a863a9...) and LSASS credential dumping (9e6c4e1f...) in Block mode (1); trade-off is blocking legacy driver utilities. Async Q&A: (1) Blocks loaded drivers: No, only new writes. (2) LSASS GUID: 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2.

### 12. `code_12_asr_adobe_office_child_processes.py` (CIS 2.11, 2.12 & 2.20 | Notes [4, 5])
Blocks Adobe Reader (7674ba52...) and audits/blocks Office (d4f940ab...) and Outlook (26190899...) child processes; trade-off is potential Outlook DLP tooltip disruption. Async Q&A: (1) Outlook impact: DLP tips. (2) Audit value: 2.

### 13. `code_13_asr_email_and_prevalence_executables.py` (CIS 2.14 & 2.15 | Notes [4, 5])
Blocks email executables/scripts (be9ba2d9...) and audits/blocks binaries failing cloud prevalence/age checks (01443614...); trade-off is whitelisting custom internal apps first. Async Q&A: (1) Blocked email types: .exe, .dll, .scr, .ps1, .vbs, .js. (2) Audit 2.15 first: Yes.

### 14. `code_14_asr_obfuscated_js_vbs_scripts.py` (CIS 2.16 & 2.17 | Notes [5, 10])
Audits/blocks obfuscated scripts (5beb7efe...) and blocks JS/VBScript downloaded executables (d3e037e1...); trade-off is potential false positives on minified enterprise scripts. Async Q&A: (1) Prerequisite 2.16: Cloud protection. (2) Mode 2.17: Block (1).

### 15. `code_15_asr_office_injection_win32_macros.py` (CIS 2.18, 2.19 & 2.25 | Notes [5, 6])
Blocks Office executable writes (3b576869...), process injection (75668c1f...), and Win32 API macro calls (92e97fa1...); trade-off is legacy VBA Win32 macros need exclusions. Async Q&A: (1) Macro evasion: Direct Win32 APIs. (2) Rollout 2.19: Audit first.

### 16. `code_16_asr_wmi_psexec_lateral_movement.py` (CIS 2.21 & 2.22 | Notes [5, 6])
Blocks WMI event subscription persistence (e6db77e5...) and audits/blocks PSExec/WMI lateral movement (d1e49aac...); trade-off is incompatibility with SCCM (CcmExec.exe). Async Q&A: (1) SCCM status 2.21: Not applicable. (2) Target: Pure Intune endpoints.

### 17. `code_17_asr_safemode_usb_ransomware_shield.py` (CIS 2.23, 2.24 & 2.26 | Notes [6, 10])
Blocks Safe Mode bcdedit reboots (33ddedf1...), unsigned USB binaries (b2b3f03d...), and audits/blocks ransomware behaviors (c1db55ab...); trade-off is USB tools stay blocked even if copied locally. Async Q&A: (1) Manual Safe Mode: WinRE. (2) Copied USB file: Remains blocked.

### 18. `code_18_cloud_block_level_and_extended_timeout.py` (CIS 2.28, 2.29 & 2.47 | Notes [6, 7, 8, 9])
Sets MpCloudBlockLevel to High+ (2/4/6), MpBafsExtendedTimeout to 1-50s, and SubmitSamplesConsent to 1 or 3; trade-off is up to 60s launch delay on unknown files. Async Q&A: (1) Max inspection: 60s. (2) High block integer: 2.

### 19. `code_19_network_pua_remote_encryption_guard.py` (CIS 2.31, 2.34, 2.35, 2.37, 2.40-2.41 | Notes [7, 8, 10])
Enforces Network Protection, ConvertWarnToBlock (Level-2), HideExclusionsFromLocalUsers, PUA blocking, and Remote Encryption Protection; trade-off is Level-2 warn-to-block can block new domains. Async Q&A: (1) Hide exclusions: Prevent attacker discovery. (2) License 2.35: Defender Plan 1+.

### 20. `code_20_scan_schedules_signatures_and_remediation.py` (CIS 2.27, 2.30, 2.32-2.33, 2.36, 2.38-2.39, 2.42-2.46, 2.48-2.50 | Notes [6, 7, 8, 9])
Enforces pre-scan signature checks, 7-day catch-up scans, dropped event logs, file hashing, OOBE protection, bi-directional NTFS monitoring, daily scans, <=4h updates, and Quarantine/Remove actions; trade-off is higher disk I/O during catch-up scans. Async Q&A: (1) Prohibited ScheduleScanDay: 8. (2) Threat actions: 2 or 3.
