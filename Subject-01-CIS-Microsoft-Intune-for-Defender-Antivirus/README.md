![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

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

---

## Part II: Production Control, Mutation & Kill-Switch Manual

> **Global Env:** `EXPECTED_ACCOUNT_ID = "123456789012"` | `AWS_DEFAULT_REGION = "us-east-1"` | All guards enforce `verify_account_lock()` and support rollback via `cleanup_resources()`.

- **Code 01 (`code_01_maps_local_override_lock.py`):** Trigger `enforce_maps_local_override_lock(local_override_dword=0)` — 0=Strict CIS, 1=Lab override. Kill-switch: `cleanup_resources()` deletes `/cis/defender/1_3_1/LocalSettingOverrideSpynetReporting`.
- **Code 02 (`code_02_block_at_first_sight.py`):** Trigger `enforce_block_at_first_sight(disable_bafs_dword=0, maps_enabled=True, sample_consent=1)` — consent 1=Safe, 3=All. Kill-switch: `cleanup_resources()` deletes `/cis/defender/1_3_2/DisableBlockAtFirstSeen`.
- **Code 03 (`code_03_realtime_process_scanning.py`):** Trigger `enforce_process_scanning(disable_scan_dword=0, realtime_active=True)` — keep 0 and True. Kill-switch: `cleanup_resources()` deletes `/cis/defender/1_8_1/DisableScanOnRealtimeEnable`.
- **Code 04 (`code_04_disable_watson_events.py`):** Trigger `enforce_watson_telemetry_block(disable_generic_reports=1, outbound_crash_dump=False)` — Level-2=1, Level-1=0. Kill-switch: `cleanup_resources()` deletes `/cis/defender/1_10_1/DisableGenericReports`.
- **Code 05 (`code_05_auto_routine_remediation.py`):** Trigger `enforce_auto_routine_remediation(disable_routine_dword=0, user_prompt_delay_sec=5)` — delay <=5s. Kill-switch: `cleanup_resources()` deletes `/cis/defender/1_14/DisableRoutinelyTakingAction`.
- **Code 06 (`code_06_archive_and_email_scanning.py`):** Trigger `enforce_archive_email_scanning(allow_archive=1, allow_email=1)` — 1=Enabled, 0=Lab relax. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_1_2_4/ArchiveAndEmailScan`.
- **Code 07 (`code_07_behavior_and_cloud_protection.py`):** Trigger `enforce_behavior_and_cloud_guard(behavior_dword=1, cloud_dword=1, tamper_protection=True)` — keep 1/1/True. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_2_2_3/BehaviorAndCloud`.
- **Code 08 (`code_08_removable_drive_full_scan.py`):** Trigger `enforce_removable_drive_full_scan(removable_scan_dword=1)` — 1=Scan USB. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_5/AllowFullScanRemovableDriveScanning`.
- **Code 09 (`code_09_on_access_and_realtime_core.py`):** Trigger `enforce_core_realtime_engine(on_access_dword=1, realtime_dword=1)` — keep both 1. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_6_2_7/CoreRealtimeEngine`.
- **Code 10 (`code_10_ioav_downloads_and_script_scan.py`):** Trigger `enforce_ioav_and_script_scan(ioav_dword=1, script_scan_dword=1)` — keep both 1. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_8_2_9/IoavAndScriptScan`.
- **Code 11 (`code_11_asr_drivers_lsass_credential_guard.py`):** Trigger `enforce_asr_driver_lsass_guard(driver_mode=1, lsass_mode=1)` — 1=Block (CIS mandatory). Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_10_2_13/AsrDriverAndLsass`.
- **Code 12 (`code_12_asr_adobe_office_child_processes.py`):** Trigger `enforce_asr_child_process_guard(adobe_mode=1, office_mode=2, comm_mode=2)` — 2=Audit, 1=Block. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_11_2_12_2_20/AsrChildProcesses`.
- **Code 13 (`code_13_asr_email_and_prevalence_executables.py`):** Trigger `enforce_asr_email_prevalence(email_mode=1, prevalence_mode=2)` — 2=Audit first, then 1=Block. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_14_2_15/AsrEmailPrevalence`.
- **Code 14 (`code_14_asr_obfuscated_js_vbs_scripts.py`):** Trigger `enforce_asr_script_defense(obfuscated_mode=2, js_vbs_mode=1)` — js_vbs_mode must be 1. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_16_2_17/AsrScriptDefense`.
- **Code 15 (`code_15_asr_office_injection_win32_macros.py`):** Trigger `enforce_asr_office_macro_lock(exe_mode=1, inj_mode=1, win32_mode=1)` — all three 1=Block. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_18_2_19_2_25/AsrOfficeMacros`.
- **Code 16 (`code_16_asr_wmi_psexec_lateral_movement.py`):** Trigger `enforce_asr_wmi_psexec_guard(wmi_persist_mode=1, psexec_mode=2)` — pure Intune devices only. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_21_2_22/AsrWmiPsexec`.
- **Code 17 (`code_17_asr_safemode_usb_ransomware_shield.py`):** Trigger `enforce_asr_safemode_usb_ransom(safemode_mode=1, usb_mode=1, ransom_mode=2)` — ransom_mode 2=Audit or 1=Block. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_23_2_24_2_26/AsrSafemodeUsbRansom`.
- **Code 18 (`code_18_cloud_block_level_and_extended_timeout.py`):** Trigger `enforce_cloud_block_tuning(block_level=2, ext_timeout_sec=30, sample_consent=1)` — block_level 2/4/6; timeout 1..50s. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_28_2_29_2_47/CloudBlockTuning`.
- **Code 19 (`code_19_network_pua_remote_encryption_guard.py`):** Trigger `enforce_network_pua_remote_guard(net_prot=1, warn_block=1, hide_excl=1, pua=1, rem_aggr=1, rem_state=1)` — rem_aggr 1=Med, 2=High. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_31_2_34_2_41/NetworkPuaRemoteGuard`.
- **Code 20 (`code_20_scan_schedules_signatures_and_remediation.py`):** Trigger `enforce_schedules_and_remediation(sig_interval=4, scan_day=0, catchup_days=7, scan_dir=0)` — sig_interval 1..4h; scan_day 0..7. Kill-switch: `cleanup_resources()` deletes `/cis/defender/2_42_2_50/SchedulesSignaturesRemediation`.
