![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-04-CIS-Microsoft-Windows-11-Enterprise

Zero-Trust Windows 11 Enterprise & Hybrid AD/Entra guards mapped to **CIS Microsoft Windows 11 Enterprise Benchmark (v5.1.1 – 11-03-2026)** & **Windows 11 26H2 Security Baseline v3.0**.

---

## `code_01_win11_password_account_lockout_policy_guard.py`
### Architect X-Ray (CIS 1.1.1-1.2.4 | Notes: `[2, 3, 4]`)
- **Threat Blocked:** Enforces >=24 password history, 1..365-day max age, >=1-day min age, >=14-char complexity with RelaxMinimumPasswordLengthLimits=1, no reversible encryption, and <=5 invalid attempts with >=15-min lockout (including Built-in Administrator).
- **Trade-off:** Eliminates brute-force and dictionary attacks while permitting long passphrases beyond 14 characters.
- **Async Q&A:** Q: Why enable RelaxMinimumPasswordLengthLimits = 1 in CIS 1.1.6? A: Permits passwords/passphrases longer than the legacy 14-character limit.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_account_policies()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_02_win11_user_rights_assignment_zero_trust_guard.py`
### Architect X-Ray (CIS 2.2.1-2.2.38 | Notes: `[4, 5, 6, 7]`)
- **Threat Blocked:** Locks high-risk privileges (Act as part of OS, Create token, Trusted for delegation, Lock pages, Modify object label) to No One, restricts Debug/Drivers/Ownership to Administrators, and denies Guests/Local accounts network & RDP logons.
- **Trade-off:** Prevents privilege escalation to Local System and blocks lateral movement via local accounts.
- **Async Q&A:** Q: Who should be assigned 'Act as part of the operating system' (CIS 2.2.3)? A: No One.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_user_rights_assignment()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_03_win11_security_options_accounts_interactive_logon_guard.py`
### Architect X-Ray (CIS 2.3.1.1-2.3.7.8 | Notes: `[8, 9, 10]`)
- **Threat Blocked:** Disables Guest account, restricts blank passwords to console only, renames default Admin/Guest, seals/signs Secure Channel with <=30d machine password age, enforces CTRL+ALT+DEL, hides last username, locks screen <=900s, sets legal notice, and caps cached logons <=4.
- **Trade-off:** Prevents credential harvesting on unlocked consoles and enforces cryptographic domain trust.
- **Async Q&A:** Q: Maximum Machine inactivity limit in CIS 2.3.7.3? A: 900 seconds (15 minutes) or fewer, not 0.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_accounts_and_interactive_logon()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_04_win11_ntlmv2_kerberos_aes_uac_secure_desktop_guard.py`
### Architect X-Ray (CIS 2.3.10.1-2.3.17.8 | Notes: `[11, 12, 13, 14]`)
- **Threat Blocked:** Blocks anonymous SAM/share enumeration and null sessions, mandates NTLMv2 only (LmCompatibilityLevel=5), restricts Kerberos to AES-128/256, mandates 128-bit NTLM SSP, and enforces UAC Admin Approval Mode with Secure Desktop and auto-deny for standard users.
- **Trade-off:** Neutralizes Pass-the-Hash, Kerberoasting RC4 downgrade, and UI spoofing UAC bypasses.
- **Async Q&A:** Q: Which LmCompatibilityLevel refuses LM & NTLM in CIS 2.3.11.6? A: 5 (Send NTLMv2 response only).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_network_crypto_and_uac()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_05_win11_system_services_spooler_winrm_xbox_lockdown_guard.py`
### Architect X-Ray (CIS 5.1-5.44 | Notes: `[15, 16, 17, 18, 19]`)
- **Threat Blocked:** Disables 23 high-risk system services (Start=4) including Bluetooth, Browser, Maps, GameInput, IIS/FTP/SSH, Print Spooler (PrintNightmare), Remote Desktop, Remote Registry, LanmanServer, SSDP/UPnP, Hotspot, WinRM, and Xbox services.
- **Trade-off:** Shrinks local and remote attack surface by shutting down unnecessary listeners.
- **Async Q&A:** Q: Registry Start value for Disabled system services in CIS Section 5? A: 4.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_system_services_lockdown()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_06_win11_defender_firewall_domain_private_public_guard.py`
### Architect X-Ray (CIS 9.1.1-9.3.9 | Notes: `[19, 20, 21]`)
- **Threat Blocked:** Enforces Windows Defender Firewall On (=1), Inbound Block (=1), Notifications Off (=1), >=16,384 KB dedicated profile logs, dropped/successful packet logging across Domain/Private/Public profiles, and blocks local firewall/IPsec rule merges on Public networks.
- **Trade-off:** Prevents rogue local firewall rules on untrusted Wi-Fi and ensures forensic packet logs.
- **Async Q&A:** Q: Minimum firewall log size in CIS 9.1.5/9.2.5/9.3.7? A: 16,384 KB.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_firewall_all_profiles()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_07_win11_advanced_audit_policy_subcategories_guard.py`
### Architect X-Ray (CIS 17.1.1-17.9.5 | Notes: `[22, 23, 24, 25]`)
- **Threat Blocked:** Enforces granular Advanced Audit Policy subcategories across Credential Validation, Account Management, PnP Activity, Process Creation (4688), Logon/Logoff, Removable Storage, Policy Change, Sensitive Privilege Use, and System Integrity.
- **Trade-off:** Captures forensic telemetry for SIEM/SOC detection of lateral movement and privilege abuse.
- **Async Q&A:** Q: Which audit subcategory logs USB/Removable Storage access in CIS 17.6.4? A: Audit Removable Storage (Success and Failure).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_advanced_audit_policies()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_08_win11_secguide_smbv1_sehop_wdigest_mss_guard.py`
### Architect X-Ray (CIS 18.4.1-18.5.12 | Notes: `[25, 26, 27]`)
- **Threat Blocked:** Enforces SecGuide.admx & MSS-legacy.admx controls: blocks remote local-account token elevation, disables SMBv1 client/server, enables Certificate Padding (CVE-2013-3900) and SEHOP, disables WDigest plaintext memory caching, disables IP source routing, enables Safe DLL Search Mode, and sets Security log warning <=90%.
- **Trade-off:** Stops Mimikatz WDigest cleartext dumping, EternalBlue SMBv1 exploits, and DLL hijacking.
- **Async Q&A:** Q: Why disable WDigest Authentication in CIS 18.4.7? A: Prevents LSASS from storing cleartext passwords in RAM.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_secguide_and_mss()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_09_win11_network_dns_smb311_hardened_unc_ipv6_guard.py`
### Architect X-Ray (CIS 18.6.4.1-18.6.23.2.1 | Notes: `[28, 29, 30, 31]`)
- **Threat Blocked:** Disables mDNS and LLMNR broadcast name resolution, enforces >=2000ms SMB auth rate limiter, mandates SMB v3.1.1 (=785) and SMB encryption, hardens NETLOGON/SYSVOL UNC paths (MutualAuth+Integrity+Privacy), disables IPv6 (255, mitigating CVE-2024-38063), and prevents Wi-Fi when on Ethernet (=3).
- **Trade-off:** Neutralizes Responder LLMNR/mDNS poisoning, MS15-011 GPO tampering, and IPv6 RCE.
- **Async Q&A:** Q: Which UNC paths require MutualAuth, Integrity, and Privacy in CIS 18.6.14.1? A: NETLOGON and SYSVOL.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_network_protocols()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_10_win11_printers_rpc_ready_print_ipps_tls_guard.py`
### Architect X-Ray (CIS 18.7.1-18.7.18 | Notes: `[32, 33]`)
- **Threat Blocked:** Blocks remote Print Spooler RPC connections (=2), enables Redirection Guard and RPC packet privacy, enables Windows Protected Print (Windows Ready Print / IPP Class Driver), restricts print drivers to Admins with Point & Print UAC prompts, and mandates IPPS with strict TLS certificate checks.
- **Trade-off:** Eliminates PrintNightmare (CVE-2021-34527) and rogue v3/v4 printer driver injection.
- **Async Q&A:** Q: What replaced legacy third-party v3/v4 drivers in July 2026 under Windows Ready Print? A: Built-in Microsoft IPP Class Driver.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_print_and_ipps_security()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---
## `code_11_win11_vbs_hvci_credential_guard_secure_launch_guard.py`
### Architect X-Ray (CIS 18.9.3.1-18.9.5.7 | Notes: `[34, 35]`)
- **Threat Blocked:** Logs command lines in process creation events, enforces CredSSP Force Updated Clients (CVE-2018-0886), enables Remote Credential Guard, and locks VBS, Secure Boot + DMA, HVCI (UEFI lock), Credential Guard (UEFI lock), Secure Launch, and Kernel-mode Hardware-enforced Stack Protection.
- **Trade-off:** Protects LSASS secrets and kernel integrity using hardware virtualization and shadow stacks.
- **Async Q&A:** Q: How can HVCI or Credential Guard with UEFI lock be disabled? A: Only physically at the machine by clearing UEFI configuration, not remotely via GPO.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_vbs_and_credential_guard()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_12_win11_dma_firewire_elam_clfs_gpo_refresh_guard.py`
### Architect X-Ray (CIS 18.9.7.1.1-18.9.19.5 | Notes: `[35, 36]`)
- **Threat Blocked:** Retroactively blocks IEEE 1394/FireWire device setup classes against DMA attacks, blocks automatic device metadata network downloads, enforces ELAM policy (=3), enables CLFS logfile cryptographic auth, and forces periodic GPO processing even if unchanged.
- **Trade-off:** Blocks cold-boot/DMA bus attacks and prevents local tampering with security GPOs.
- **Async Q&A:** Q: What does ELAM DriverLoadPolicy = 3 allow in CIS 18.9.13.1? A: Good, unknown, and bad-but-critical boot drivers; blocks non-critical bad drivers.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_dma_elam_and_gpo()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_13_win11_kernel_dma_laps_lsass_runasppl_guard.py`
### Architect X-Ray (CIS 18.9.24.1-18.9.27.2 | Notes: `[38, 39]`)
- **Threat Blocked:** Blocks external devices incompatible with Kernel DMA Protection (=0), configures Windows LAPS (AD/Entra backup, encryption=1, complexity >=4, >=15 chars, <=30 days, <=8h post-auth reset/logoff), blocks custom LSASS SSPs/APs, and runs LSASS as Protected Process Light with UEFI Lock.
- **Trade-off:** Eliminates shared local admin passwords and blocks Mimikatz LSASS memory dumping.
- **Async Q&A:** Q: Minimum Windows LAPS password length in CIS 18.9.26.5? A: >= 15 characters.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_kernel_dma_laps_and_lsass()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_14_win11_logon_pin_sleep_s3_rpc_ntp_sudo_guard.py`
### Architect X-Ray (CIS 18.9.29.1-18.9.54 | Notes: `[40, 41, 42, 43]`)
- **Threat Blocked:** Hides sign-in details, disables picture password and convenience PIN, blocks NetBIOS DC discovery, disables S1-S3 connected-standby sleep (forcing S4 Hibernation) with password on wake, enforces authenticated RPC, enables NTP client/disables NTP server, and disables sudo.exe (CVE-2024-43571).
- **Trade-off:** Protects BitLocker keys in RAM during sleep and closes sudo elevation spoofing.
- **Async Q&A:** Q: Why disable S1-S3 sleep states for BitLocker systems in CIS 18.9.35.6.3-4? A: S1-S3 keeps RAM powered with BitLocker keys exposed to cold-boot/DMA attacks.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_logon_sleep_and_sudo()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_15_win11_appx_autoplay_biometrics_bitlocker_fve_guard.py`
### Architect X-Ray (CIS 18.10.4.1-18.10.10.3.15 | Notes: `[44, 45, 46, 47, 48, 49]`)
- **Threat Blocked:** Blocks unsigned per-user Appx packages, disables AutoPlay/AutoRun across all drives (=255), enables Windows Hello facial anti-spoofing, and enforces full BitLocker FVE (software encryption only, OS 48-digit recovery password + mandatory AD DS backup, smart card & deny-write on unencrypted removable drives).
- **Trade-off:** Protects data-at-rest across OS/Fixed/Removable drives and blocks USB AutoRun malware.
- **Async Q&A:** Q: Why disable hardware-based SED encryption in BitLocker (CIS 18.10.10)? A: Avoids self-encrypting drive firmware vulnerabilities (ADV180028).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_bitlocker_and_autoplay()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_16_win11_telemetry_winget_eventlog_motw_mdag_guard.py`
### Architect X-Ray (CIS 18.10.16.1-18.10.43.6 | Notes: `[50, 51, 52, 53, 54]`)
- **Threat Blocked:** Caps diagnostic data <=1, blocks Internet peer Delivery Optimization, disables App Installer/winget CLI, sizes Security log >=196,608 KB and App/System logs >=32,768 KB, preserves Mark of the Web (MOTW) and Explorer DEP, and runs Microsoft Defender Application Guard in Managed Mode.
- **Trade-off:** Isolates untrusted Edge browsing in a hardware VM sandbox and prevents winget bypasses.
- **Async Q&A:** Q: Minimum Security event log max size in CIS 18.10.26.2.2? A: 196,608 KB.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_winget_logs_and_mdag()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_17_win11_onedrive_rds_nla_tls_drive_redirection_guard.py`
### Architect X-Ray (CIS 18.10.50.1-18.10.57.3.11.1 | Notes: `[55, 56, 57]`)
- **Threat Blocked:** Blocks consumer OneDrive sync, blocks saved RDP passwords, denies inbound RDS connections by default, disables drive/COM/LPT/PnP/WebAuthn/clipboard redirection, and mandates prompt-for-password, secure RPC, TLS SecurityLayer=2, NLA=1, High encryption=3, and <=15-min idle timeout.
- **Trade-off:** Prevents data exfiltration over RDP channels and enforces Network Level Authentication.
- **Async Q&A:** Q: Which SecurityLayer value enforces TLS/SSL in RDS (CIS 18.10.57.3.9.3)? A: 2.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_onedrive_and_rds_security()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_18_win11_cortana_recall_smartscreen_wtds_installer_guard.py`
### Architect X-Ray (CIS 18.10.59.3-18.10.82.1 | Notes: `[58, 59, 60]`)
- **Threat Blocked:** Disables Cortana, Widgets, and Windows AI Recall (screen snapshot capture), enables all 5 Enhanced Phishing Protection (WTDS) sensors, locks SmartScreen to Warn and prevent bypass (Block), disables Game DVR broadcasting, and enables Windows Hello ESS.
- **Trade-off:** Stops Windows AI Recall from capturing passwords on screen and blocks phishing password reuse.
- **Async Q&A:** Q: What security risk does disabling Windows AI Recall (CIS 18.10.73.1) mitigate? A: Prevents periodic screen snapshots from storing sensitive credentials locally.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_recall_and_smartscreen()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_19_win11_msi_elevated_powershell_winrm_sandbox_guard.py`
### Architect X-Ray (CIS 18.10.82.2-18.10.92.3 | Notes: `[61, 62]`)
- **Threat Blocked:** Disables AlwaysInstallElevated (=0) and MPR password transmission, blocks automatic restart sign-on, enables PowerShell Script Block Logging and Transcription, disables WinRM Basic/unencrypted/auto-config/RunAs storage, and isolates Windows Sandbox (no clipboard, folders, or network).
- **Trade-off:** Eliminates MSI privilege escalation, fileless PowerShell blind spots, and Sandbox escape paths.
- **Async Q&A:** Q: Why must AlwaysInstallElevated be Disabled (0) in both Computer and User GPO (CIS 18.10.82.2)? A: Prevents standard users from installing malicious MSI packages as SYSTEM.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_powershell_winrm_and_sandbox()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---

## `code_20_win11_windows_update_wpad_proxy_user_gpo_guard.py`
### Architect X-Ray (CIS 18.10.93.2.1-19.7.46.2.1 | Notes: `[63, 64, 65, 66]`)
- **Threat Blocked:** Locks Exploit Protection settings, enforces daily automatic updates with 0-day Quality Update deferral and no Pause button, disables WPAD and loopback proxy auth via CIS.admx, and enforces User GPO Zone Information (=2), AV attachment scan (=3), NoInplaceSharing, and PreventCodecDownload.
- **Trade-off:** Ensures zero-day patch velocity, stops WPAD MiTM proxy hijacking, and hardens user profiles.
- **Async Q&A:** Q: Which custom ADMX template provides Disable WPAD in CIS 18.11.1? A: CIS.admx / CIS.adml from the CIS Build Kit.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `host_id` & payload to `enforce_win11_update_wpad_and_user_gpo()`.
- **Mutate:** Edit GPO/registry keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(host_id)` to clear active locks.

---
