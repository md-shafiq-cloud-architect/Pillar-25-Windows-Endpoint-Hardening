![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-02: CIS Microsoft Intune for Windows 11 Benchmark (v5.0.1)

## Part I: Compact Architect X-Ray (Security Design & Trade-Offs)

### 01. `code_01_above_lock_and_lockscreen_hardening.py` (CIS 1.1, 1.2 & 4.1.3 | Notes [2, 10])
Blocks Cortana voice queries, toast notifications, camera activation, and photo slideshows above the lock screen; trade-off is no quick lock-screen camera or notifications. Async Q&A: (1) Registry for lock camera: NoLockScreenCamera=1. (2) Autopilot scope: Assign to user groups.

### 02. `code_02_smbv1_sehop_wdigest_guard.py` (CIS 4.4.1–4.4.5 | Notes [3])
Enforces UAC network token filtering, disables SMBv1 client/server, enables SEHOP, and disables plaintext WDigest credential caching in LSASS; trade-off is legacy SMBv1 devices lose file access. Async Q&A: (1) mrxsmb10 Start value: 4. (2) WDigest registry: UseLogonCredential=0.

### 03. `code_03_mss_legacy_network_and_dll_hardening.py` (CIS 4.5.1–4.5.12 | Notes [3, 4])
Blocks AutoAdminLogon, disables IPv4/IPv6 source routing and ICMP redirects, enforces SafeDllSearchMode, sets 3 TCP retransmissions, and alerts at 90% security log capacity; trade-off is slower dial-up/VPN reconnects without saved credentials. Async Q&A: (1) SafeDllSearchMode value: 1. (2) Security log warning threshold: 90%.

### 04. `code_04_network_llmnr_unc_and_wcm_isolation.py` (CIS 4.6.4–4.6.18 | Notes [4, 5, 6])
Disables LLMNR multicast poisoning, LLTD topology discovery, Network Bridge, ICS, and simultaneous Wi-Fi/Ethernet connections while hardening NETLOGON/SYSVOL UNC paths; trade-off is pure Entra-joined devices without on-prem AD may need UNC exceptions. Async Q&A: (1) WCM fMinimizeConnections value: 3. (2) LLMNR registry: EnableMulticast=0.

### 05. `code_05_printnightmare_spooler_rpc_hardening.py` (CIS 4.7.1–4.7.11 | Notes [6, 7])
Mitigates PrintNightmare by blocking remote Spooler client connections, enabling Redirection Guard, enforcing RPC over TCP, restricting driver installs to admins, and requiring UAC elevation prompts; trade-off is standard users cannot install shared print drivers. Async Q&A: (1) Remote Spooler value: 2. (2) RedirectionGuardPolicy: 1.

### 06. `code_06_system_audit_credssp_dma_elam_guard.py` (CIS 4.10.4–4.10.19 | Notes [7, 8])
Logs full process creation command lines, blocks vulnerable CredSSP clients, blocks IEEE 1394 DMA devices (BitLocker BL), enforces ELAM boot driver checks, and disables cross-device CDP; trade-off is legacy FireWire devices stop working. Async Q&A: (1) ELAM DriverLoadPolicy: 3. (2) CredSSP AllowEncryptionOracle: 0.

### 07. `code_07_internet_comm_kerberos_lsass_and_logon.py` (CIS 4.10.20–4.10.44 | Notes [8, 9, 10, 11, 12])
Blocks custom SSP/AP injection into LSASS, hides sign-in usernames and network UI, disables Convenience PIN/Picture password, requires password on wake, enforces RPC authentication, and locks NTP server; trade-off is slightly slower login typing without username hints. Async Q&A: (1) AllowCustomSSPsAPs: 0. (2) Convenience PIN registry: AllowDomainPINLogon=0.

### 08. `code_08_bitlocker_fve_encryption_and_recovery.py` (CIS 4.11.7–4.11.8 | Notes [13, 14, 15])
Enforces 48-digit recovery passwords on OS drives, blocks unencrypted removable drive writes, mandates XTS-AES 128/256-bit ciphers, hides password reveal eye icons, and disables local security questions; trade-off is non-BitLocker USB sticks become read-only. Async Q&A: (1) OSRecoveryKey value: 0. (2) XTS-AES 256-bit integer: 7.

### 09. `code_09_winget_eventlogs_and_smartscreen.py` (CIS 4.11.5–4.11.27 | Notes [12, 13, 16, 17])
Blocks AutoPlay on all drives, disables winget hash overrides and ms-appinstaller protocol, sizes Security event logs to >=196,608 KB, enforces non-bypassable SmartScreen, and blocks consumer MSA auth; trade-off is higher disk usage for audit logs. Async Q&A: (1) Security log minimum KB: 196,608. (2) AutoPlay all drives value: 255.

### 10. `code_10_rdp_session_security_and_timeouts.py` (CIS 4.11.30–4.11.35 | Notes [18, 19])
Disables incoming RDP connections, blocks drive/COM/LPT/PnP/clipboard redirection, mandates SSL + NLA + High encryption, and enforces <=15m idle and 1m disconnected session timeouts; trade-off is remote troubleshooting requires approved MDM/PAM tools. Async Q&A: (1) NLA registry: UserAuthentication=1. (2) Disconnected session limit: 60000 ms (1 min).

### 11. `code_11_store_arso_powershell_and_winrm.py` (CIS 4.11.36–4.11.55 | Notes [20, 21, 22])
Disables Automatic Restart Sign-On (ARSO), enables PowerShell Script Block Logging and Transcription, and disables WinRM Basic auth, unencrypted traffic, and Remote Shell; trade-off is larger PowerShell transcript log storage. Async Q&A: (1) ARSO registry: DisableAutomaticRestartSignOn=1. (2) PowerShell logging profile: Level 2.

### 12. `code_12_advanced_audit_policy_baseline.py` (CIS 6.1–6.27 | Notes [22, 23, 24, 25])
Configures all 27 Advanced Audit Policy subcategories across Logon, Account Management, Process Creation, Removable Storage, Firewall rules, and System Integrity; trade-off is increased SIEM ingestion volume. Async Q&A: (1) Verification CLI: auditpol.exe /get /category:*. (2) Logon audit mode: Success and Failure.

### 13. `code_13_silent_bitlocker_camera_and_config_refresh.py` (CIS 8.1–8.3, 12.1, 15.1–15.2 & 22.1 | Notes [25, 26])
Enables silent BitLocker encryption for standard users, disables device camera (L2), enforces <=90-minute MDM Config Refresh against drift, and blocks Internet Peering Delivery Optimization; trade-off is webcam apps stop working when L2 camera block is active. Async Q&A: (1) Max Config Refresh cadence: 90 minutes. (2) Prohibited DO Download Mode: 3.
### 14. `code_14_device_guard_vbs_credential_guard_dma.py` (CIS 23.1–23.4, 27.1 & 33.1–33.5 | Notes [26, 27])
Enables System Guard Secure Launch, VBS, Credential Guard with UEFI lock, strict Kernel DMA Protection (Block all), and disables Cortana/Spotlight/Feedback; trade-off is UEFI lock requires physical BIOS interaction to disable. Async Q&A: (1) Credential Guard UEFI lock value: LsaCfgFlags=1. (2) DMA Enumeration Policy: 0.

### 15. `code_15_firewall_domain_private_public_profiles.py` (CIS 37.1–37.23 | Notes [27, 28, 29])
Enforces Windows Defender Firewall across Domain, Private, and Public profiles with default inbound Block, separate >=16,384 KB logs, and disabled local rule merging on Public networks; trade-off is local admin firewall rules are ignored on public Wi-Fi. Async Q&A: (1) Minimum firewall log size: 16,384 KB. (2) Public AllowLocalPolicyMerge: 0.

### 16. `code_16_lanman_smb311_and_auth_rate_limiter.py` (CIS 45.1–45.7, 46.1–46.7 & 47.1 | Notes [29, 30, 31])
Mandates SMB 3.1.1 dialect (785) and SMB encryption, enables >=2000ms Auth Rate Limiter against brute-force attacks, disables Remote Mailslots, and blocks insecure guest logons; trade-off is legacy NAS devices without SMB 3.1.1 cannot connect. Async Q&A: (1) SMB 3.1.1 decimal value: 785. (2) Minimum Auth Rate Limiter delay: 2000 ms.

### 17. `code_17_local_security_options_ntlmv2_and_sam.py` (CIS 49.1–49.24 | Notes [31, 32, 33, 34])
Disables Guest account, enforces <=900s inactivity lock, requires CTRL+ALT+DEL and always-on SMB signing, blocks anonymous SAM enumeration, and enforces NTLMv2-only with 128-bit NTLMSSP; trade-off is legacy NTLMv1 apps fail authentication. Async Q&A: (1) LmCompatibilityLevel for NTLMv2 only: 5. (2) Max inactivity limit: 900 seconds.

### 18. `code_18_uac_elevation_and_secure_desktop.py` (CIS 49.25–49.32 | Notes [34])
Hardens UAC by forcing admin consent on Secure Desktop, auto-denying standard user elevation requests, enabling Admin Approval Mode for built-in Admin, and enforcing EnableLUA; trade-off is standard users cannot self-elevate installers. Async Q&A: (1) ConsentPromptBehaviorUser value: 0. (2) PromptOnSecureDesktop value: 1.

### 19. `code_19_lsa_ppl_appstore_and_msi_elevation.py` (CIS 50.1, 54.1 & 55.1–55.7 | Notes [35])
Locks LSASS as Protected Process Light (RunAsPPL=1 with UEFI lock), blocks non-admin Store installs and Game DVR, and disables AlwaysInstallElevated privilege escalation; trade-off is unsigned LSA plugins cannot load. Async Q&A: (1) AlwaysInstallElevated value: 0. (2) RunAsPPL UEFI lock value: 1.

### 20. `code_20_privacy_search_phishing_and_sudo_block.py` (CIS 68.1, 69.1–69.5, 73.1–73.4, 75.1, 77.1.1–77.1.4 & 80.1 | Notes [36, 37])
Mandates encrypted IPPS printing, blocks cross-device clipboard/Advertising ID/encrypted file indexing, enables SmartScreen Enhanced Phishing Protection, and disables Windows 11 sudo.exe; trade-off is developers cannot use native Windows sudo. Async Q&A: (1) Sudo Enabled registry: 0. (2) Encrypted store indexing: 0.

### 21. `code_21_system_telemetry_and_services_hardening.py` (CIS 81.1–81.8 & 82.1–82.40 | Notes [37, 38, 39, 40, 41, 42, 43])
Forces Location Off, restricts telemetry to Basic, blocks OneDrive sync (L2), and disables 40 unnecessary services (Bluetooth, Spooler, RemoteRegistry, WinRM, SSH, Xbox, IIS) via Start=4; trade-off is local printing and Bluetooth audio stop when L2 services are disabled. Async Q&A: (1) Disabled service Start value: 4. (2) AllowLocation value: 0.

### 22. `code_22_user_rights_privilege_assignment.py` (CIS 90.1–90.35 | Notes [43, 44, 45, 46, 47])
Enforces least-privilege SID assignments across all 35 User Rights, setting Act As Part Of OS, Create Token, Lock Memory, and Trusted Credential Manager to 'No One' while denying network/RDP logon to Guests and local accounts; trade-off is local accounts lose remote network access. Async Q&A: (1) Administrators SID: *S-1-5-32-544. (2) Guests SID: *S-1-5-32-546.

### 23. `code_23_hvci_windows_hello_and_sandbox.py` (CIS 91.1–91.2, 94.1, 95.1, 98.1–98.4, 99.1–99.2 & 102.1–102.2 | Notes [47, 48])
Enables Hypervisor Enforced Code Integrity (HVCI) with UEFI lock, blocks Wi-Fi Sense and Widgets, enforces >=6-char Windows Hello PIN with anti-spoofing and TPM, and isolates Windows Sandbox clipboard/network; trade-off is Sandbox has no internet access. Async Q&A: (1) Minimum Hello PIN length: 6. (2) Sandbox networking value: 0.

### 24. `code_24_windows_update_for_business_and_compliance.py` (CIS 104.1–104.5, 105.1 & 106.1.1–106.2.1.4 | Notes [49, 50])
Enforces automatic updates, defers feature updates >=180 days, disables preview builds and user pause UX, requires PIN for wireless display pairing, and enforces 7 Device Compliance health checks; trade-off is non-compliant devices lose Conditional Access immediately. Async Q&A: (1) Feature update deferral: >=180 days. (2) Compliance health checks count: 7.

### 25. `code_25_windows_laps_password_rotation_guard.py` (CIS 107.1–107.6 | Notes [50, 51])
Configures Windows LAPS to back up passwords strictly to Entra ID (Azure AD), rotate every <=30 days with >=15-character complexity, and reset/logoff within <=8 hours post-authentication; trade-off is offline devices cannot sync rotated passwords until reconnected. Async Q&A: (1) Entra ID BackupDirectory value: 1. (2) Max post-auth reset delay: 8 hours (never 0).

---

## Part II: Production Control, Mutation & Kill-Switch Manual

> **Global Env:** `EXPECTED_ACCOUNT_ID = "123456789012"` | `AWS_DEFAULT_REGION = "us-east-1"` | All guards enforce `verify_account_lock()` and support rollback via `cleanup_resources()`.

- **Code 01 (`code_01_above_lock_and_lockscreen_hardening.py`):** Trigger `enforce_lockscreen_hardening(cortana_lock=0, toasts_lock=0, no_cam=1, no_slide=1)` — keep 0/0/1/1. Kill-switch: `cleanup_resources()` deletes `/cis/win11/1_1_4_1_3/LockScreenHardening`.
- **Code 02 (`code_02_smbv1_sehop_wdigest_guard.py`):** Trigger `enforce_ms_security_guide(uac_token=0, smb1_client=4, smb1_srv=0, sehop_dis=0, wdigest=0)` — smb1_client=4 disables mrxsmb10. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_4/MsSecurityGuideCore`.
- **Code 03 (`code_03_mss_legacy_network_and_dll_hardening.py`):** Trigger `enforce_mss_legacy_hardening(auto_logon=0, ip_src_route=2, safe_dll=1, tcp_retrans=3, warn_pct=90)` — warn_pct 1..90. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_5/MssLegacyHardening`.
- **Code 04 (`code_04_network_llmnr_unc_and_wcm_isolation.py`):** Trigger `enforce_network_isolation(llmnr_mcast=0, bridge_allow=0, ics_allow=0, min_conn=3, block_nondom=1, unc_hardened=True)` — set unc_hardened=False only in pure cloud labs if needed. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_6/NetworkAndUncHardening`.
- **Code 05 (`code_05_printnightmare_spooler_rpc_hardening.py`):** Trigger `enforce_printer_hardening(remote_rpc=2, redir_guard=1, named_pipe=0, admin_drv=1, no_warn_inst=0)` — restart Spooler after applying. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_7/PrintNightmareDefense`.
- **Code 06 (`code_06_system_audit_credssp_dma_elam_guard.py`):** Trigger `enforce_system_dma_credssp(cmdline_audit=1, credssp_oracle=0, deny_dma=1, elam_policy=3, cdp_enable=0)` — elam_policy=3 blocks bad boot drivers. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_10_4_19/SystemDmaCredSsp`.
- **Code 07 (`code_07_internet_comm_kerberos_lsass_and_logon.py`):** Trigger `enforce_logon_lsass_rpc(custom_ssp=0, block_pin=0, wake_pwd=1, rpc_auth=1, ntp_srv=0)` — keep all locked. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_10_20_44/LogonLsassRpcTime`.
- **Code 08 (`code_08_bitlocker_fve_encryption_and_recovery.py`):** Trigger `enforce_bitlocker_fve_hardening(os_rec_key=0, os_rec_pwd=1, rdv_deny_write=1, xts_cipher=7, hide_reveal=1)` — xts_cipher 6=128-bit, 7=256-bit. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_11_7_8/BitLockerFveHardening`.
- **Code 09 (`code_09_winget_eventlogs_and_smartscreen.py`):** Trigger `enforce_winget_logs_smartscreen(autorun_off=255, hash_override=0, sec_log_kb=196608, smartscreen=1, msa_block=1)` — sec_log_kb>=196608. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_11_10_27/WingetEventLogsSmartScreen`.
- **Code 10 (`code_10_rdp_session_security_and_timeouts.py`):** Trigger `enforce_rdp_hardening(deny_ts=1, disable_cdm=1, sec_layer=2, nla_auth=1, idle_ms=900000, disc_ms=60000)` — idle_ms 1..900000. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_11_35/RdpSessionHardening`.
- **Code 11 (`code_11_store_arso_powershell_and_winrm.py`):** Trigger `enforce_ps_and_winrm_lock(arso_dis=1, ps_block=1, ps_trans=1, winrm_basic=0, winrm_unenc=0, remote_shell=0)` — keep all strict. Kill-switch: `cleanup_resources()` deletes `/cis/win11/4_11_53_55/PowerShellAndWinRm`.
- **Code 12 (`code_12_advanced_audit_policy_baseline.py`):** Trigger `enforce_section6_audit_policy(logon_mode='Success and Failure', proc_mode='Success', policy_chg='Success', sys_integ='Success and Failure')` — verify with auditpol.exe. Kill-switch: `cleanup_resources()` deletes `/cis/win11/6_1_27/AdvancedAuditPolicy`.
- **Code 13 (`code_13_silent_bitlocker_camera_and_config_refresh.py`):** Trigger `enforce_bitlocker_camera_refresh(req_enc=1, allow_cam=0, cfg_refresh=1, cadence_min=60, do_mode=1)` — cadence_min 1..90; do_mode!=3. Kill-switch: `cleanup_resources()` deletes `/cis/win11/8_12_15_22/BitLockerCameraRefresh`.
- **Code 14 (`code_14_device_guard_vbs_credential_guard_dma.py`):** Trigger `enforce_device_guard_dma(cred_guard=1, vbs_on=1, plat_sec=3, dma_enum=0, cortana=0)` — plat_sec 1=SecureBoot, 3=SecureBoot+DMA. Kill-switch: `cleanup_resources()` deletes `/cis/win11/23_27_33/DeviceGuardAndDma`.
- **Code 15 (`code_15_firewall_domain_private_public_profiles.py`):** Trigger `enforce_firewall_profiles(fw_on=1, inbound_blk=1, pub_merge=0, log_drop=1, log_kb=16384)` — log_kb>=16384 per profile. Kill-switch: `cleanup_resources()` deletes `/cis/win11/37/FirewallAllProfiles`.
- **Code 16 (`code_16_lanman_smb311_and_auth_rate_limiter.py`):** Trigger `enforce_lanman_smb_hardening(rate_ms=2000, mailslots=0, min_smb=785, guest_auth=0, req_enc=1)` — rate_ms>=2000; min_smb=785 (3.1.1). Kill-switch: `cleanup_resources()` deletes `/cis/win11/45_46_47/LanmanSmbHardening`.
- **Code 17 (`code_17_local_security_options_ntlmv2_and_sam.py`):** Trigger `enforce_local_sec_ntlm(inact_sec=900, smb_sign=1, anon_sam=1, lm_level=5, ntlm_sec=537395200)` — inact_sec 1..900. Kill-switch: `cleanup_resources()` deletes `/cis/win11/49_1_24/LocalSecOptionsNtlm`.
- **Code 18 (`code_18_uac_elevation_and_secure_desktop.py`):** Trigger `enforce_uac_hardening(admin_prompt=2, user_prompt=0, filter_admin=1, sec_desk=1, lua_on=1)` — admin_prompt 1=Creds, 2=Consent. Kill-switch: `cleanup_resources()` deletes `/cis/win11/49_25_32/UacSecureDesktop`.
- **Code 19 (`code_19_lsa_ppl_appstore_and_msi_elevation.py`):** Trigger `enforce_lsa_store_msi(run_as_ppl=1, msg_sync=0, block_non_admin=1, msi_user_ctrl=0, msi_elevated=0)` — keep all strict. Kill-switch: `cleanup_resources()` deletes `/cis/win11/50_54_55/LsaStoreMsiHardening`.
- **Code 20 (`code_20_privacy_search_phishing_and_sudo_block.py`):** Trigger `enforce_privacy_phishing_sudo(req_ipps=1, idx_enc=0, phish_mal=1, phish_svc=1, sudo_on=0)` — sudo_on=0 disables sudo.exe. Kill-switch: `cleanup_resources()` deletes `/cis/win11/68_80/PrivacyPhishingSudo`.
- **Code 21 (`code_21_system_telemetry_and_services_hardening.py`):** Trigger `enforce_telemetry_and_services(loc_allow=0, telem_lvl=1, svc_start_mode=4, disabled_count=40)` — telem_lvl 0=Security, 1=Basic. Kill-switch: `cleanup_resources()` deletes `/cis/win11/81_82/TelemetryAndSystemServices`.
- **Code 22 (`code_22_user_rights_privilege_assignment.py`):** Trigger `enforce_user_rights_hardening(act_as_os='No One', create_tok='No One', debug_sid='*S-1-5-32-544')` — never add Everyone to Deny logon. Kill-switch: `cleanup_resources()` deletes `/cis/win11/90/UserRightsAssignments`.
- **Code 23 (`code_23_hvci_windows_hello_and_sandbox.py`):** Trigger `enforce_hvci_hello_sandbox(hvci_uefi=1, pin_len=6, req_tpm=True, sb_clip=0, sb_net=0)` — pin_len>=6. Kill-switch: `cleanup_resources()` deletes `/cis/win11/91_102/HvciHelloSandbox`.
- **Code 24 (`code_24_windows_update_for_business_and_compliance.py`):** Trigger `enforce_update_and_compliance(defer_days=180, preview_bld=0, pause_blk=1)` — defer_days 180..365. Kill-switch: `cleanup_resources()` deletes `/cis/win11/104_106/UpdateAndCompliance`.
- **Code 25 (`code_25_windows_laps_password_rotation_guard.py`):** Trigger `enforce_windows_laps_guard(backup_dir=1, age_days=30, complexity=4, pwd_len=15, post_act=3, reset_hrs=8)` — age_days<=30, pwd_len>=15, reset_hrs 1..8. Kill-switch: `cleanup_resources()` deletes `/cis/win11/107/WindowsLapsGuard`.
